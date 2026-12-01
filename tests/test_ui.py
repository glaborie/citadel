"""Console views: session gating, CSRF, and who may decide what.

The Keycloak redirect itself is not exercised here; the session cookie is
signed directly so the tests drive the same routes a logged-in browser would.
"""

from __future__ import annotations

import json
import time
import urllib.error
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any, cast

import jwt
import pytest
from fastapi.testclient import TestClient

from citadel import net
from citadel.identity import IdentityError, KeycloakVerifier, Principal
from citadel.limits import MAX_REASON_CHARS
from citadel.ui import app as ui_app
from tests.conftest import user_token

KEY = "test-session-key-0123456789abcdef"
RUN = "11111111-1111-1111-1111-111111111111"
REQUEST = "22222222-2222-2222-2222-222222222222"


class Cursor:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def fetchall(self) -> list[Any]:
        return self._rows

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else None


class FakeDB:
    def __init__(self) -> None:
        self.tenants: list[str] = []
        self.statements: list[tuple[str, tuple[Any, ...]]] = []
        self.runs = [(RUN, "user-alice", "docker", "T1", "created", "2026-01-01")]
        self.pending: list[tuple[Any, ...]] = [
            (REQUEST, RUN, "restart_service", "docker", "T1", "user-alice", "now", [])
        ]
        self.request: list[Any] = [
            (
                REQUEST,
                RUN,
                "restart_service",
                "docker",
                {"service": "checkout-api"},
                "T1",
                "policy.tier_requires_approval",
                "user-alice",
                "pending",
                "2026-01-01",
                [],
                None,
                None,
                "2026-01-01 00:05:00+00:00",
            )
        ]
        self.events: list[Any] = [
            (1, "policy.decision", "agent", "docker", {"decision": "requires_approval"}, "now")
        ]
        self.calls = [("restart_service", "executed", "now")]

    @contextmanager
    def connect(self, _dsn: str, tenant: str) -> Iterator[FakeConn]:
        self.tenants.append(tenant)
        yield FakeConn(self)


class FakeConn:
    def __init__(self, db: FakeDB) -> None:
        self._db = db

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Cursor:
        statement = " ".join(sql.split())
        self._db.statements.append((statement, params))
        if statement.startswith("SELECT id, user_id, agent_id"):
            return Cursor(self._db.runs)
        if statement.startswith("SELECT id, run_id, tool, agent_id, arguments"):
            return Cursor(self._db.request)
        if statement.startswith("SELECT id, run_id, tool, agent_id, tier"):
            return Cursor(self._db.pending)
        if statement.startswith("SELECT seq, event_type"):
            return Cursor(self._db.events)
        if statement.startswith("SELECT tool, status, created_at"):
            return Cursor(self._db.calls)
        # No UPDATE is answered on purpose: the console must never write here, and
        # an unexpected statement fails the test that reached it (#245).
        raise AssertionError(f"unexpected SQL: {statement}")


def session(**overrides: Any) -> str:
    claims: dict[str, Any] = {
        "access_token": "user-access-token",
        "refresh_token": "user-refresh-token",
        "sub": "user-carol",
        "tenant": "lab-a",
        "roles": ["approver"],
        "csrf": "csrf-value",
        "access_exp": int(time.time()) + 3600,
        "exp": int(time.time()) + 60,
    }
    claims.update(overrides)
    return jwt.encode(claims, KEY, algorithm="HS256")


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, FakeDB]:
    db = FakeDB()
    monkeypatch.setattr(ui_app, "tenant_connection", db.connect)
    # Plain-http TestClient: the cookie flag is exercised by its own tests, and
    # the rest of the suite logs in by setting the unprefixed cookie directly.
    app = ui_app.create_app(
        dsn="postgres://fake",
        api_url="http://api.test",
        session_key=KEY,
        issuer="http://keycloak.test/realms/citadel",
        client_id="citadel-console",
        redirect_uri="http://console.test/callback",
        cookie_secure=False,
    )
    return TestClient(app), db


def _login(client: TestClient, **overrides: Any) -> None:
    client.cookies.set(ui_app.COOKIE, session(**overrides))


def test_no_session_redirects_to_login(env: tuple[TestClient, FakeDB]) -> None:
    client, _ = env
    response = client.get("/runs", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_expired_session_redirects_to_login(env: tuple[TestClient, FakeDB]) -> None:
    client, _ = env
    _login(client, exp=int(time.time()) - 1)
    assert client.get("/runs", follow_redirects=False).status_code == 303


def test_unknown_role_is_refused(env: tuple[TestClient, FakeDB]) -> None:
    client, _ = env
    _login(client, roles=["nobody"])
    assert client.get("/runs").status_code == 403


def test_runs_list_is_tenant_scoped(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    _login(client, roles=["operator"])
    response = client.get("/runs")
    assert response.status_code == 200
    assert "11111111" in response.text
    assert db.tenants and set(db.tenants) == {"lab-a"}


def test_argument_preview_is_escaped(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    db.request[0] = (*db.request[0][:4], {"note": "<script>alert(1)</script>"}, *db.request[0][5:])
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")
    assert response.status_code == 200
    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;" in response.text


def test_the_pending_list_shows_the_content_flags(
    env: tuple[TestClient, FakeDB],
) -> None:
    """The approver scans the list; the taint has to be visible there, not only in detail."""
    client, db = env
    db.pending = [
        (
            REQUEST,
            RUN,
            "restart_service",
            "docker",
            "T1",
            "user-alice",
            "now",
            ["untrusted_external", "prompt_injection"],
        )
    ]
    _login(client)
    response = client.get("/approvals")
    assert response.status_code == 200
    assert "prompt_injection" in response.text
    assert "untrusted_external" in response.text


def test_reading_the_list_decides_nothing(env: tuple[TestClient, FakeDB]) -> None:
    """#245: expiry follows the workflow's timer, not whoever opened the page.

    The console used to flip a stale row to `expired` inside the GET handler, so
    the pending count depended on the last reader and a row could be expired by
    a process whose TTL setting differed from the worker's.
    """
    client, db = env
    _login(client)

    assert client.get("/approvals").status_code == 200
    assert client.get(f"/approvals/{REQUEST}").status_code == 200

    writes = [statement for statement, _ in db.statements if not statement.startswith("SELECT")]
    assert writes == [], writes


def test_the_detail_view_warns_on_prompt_injection(env: tuple[TestClient, FakeDB]) -> None:
    """ADR-028: the one fact that should make the approver suspicious, where they cannot miss it."""
    client, db = env
    db.request = [
        (
            REQUEST,
            RUN,
            "restart_service",
            "docker",
            {"service": "checkout-api"},
            "T1",
            "policy.tier_requires_approval",
            "user-alice",
            "pending",
            "2026-01-01",
            ["untrusted_external", "prompt_injection"],
            None,
            None,
            "2026-01-01 00:05:00+00:00",
        )
    ]
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")
    assert response.status_code == 200
    assert "flagged prompt_injection" in response.text
    assert "Content flags" in response.text


def test_a_clean_row_shows_no_flags_and_no_warning(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")
    assert response.status_code == 200
    assert "flagged prompt_injection" not in response.text


def test_the_detail_view_renders_the_diff(env: tuple[TestClient, FakeDB]) -> None:
    """ADR-009: the approver reads the change, not only the arguments naming it."""
    client, db = env
    db.request[0] = (
        REQUEST,
        RUN,
        "open_remediation_pr",
        "github",
        {"repo": "acme/infra", "base": "main", "head": "fix/oom"},
        "T1",
        "policy.tier_requires_approval",
        "user-alice",
        "pending",
        "2026-01-01",
        [],
        "--- a/restart-policy.yml\n+++ b/restart-policy.yml\n+restart: always\n",
        None,
        "2026-01-01 00:05:00+00:00",
    )
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")

    assert response.status_code == 200
    assert "<h2>Diff</h2>" in response.text
    assert "+restart: always" in response.text


def test_the_diff_is_escaped(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    db.request[0] = (
        *db.request[0][:11],
        "+<script>alert(1)</script>",
        None,
        "2026-01-01 00:05:00+00:00",
    )
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")

    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;" in response.text


def test_a_missing_diff_is_stated_not_silently_omitted(env: tuple[TestClient, FakeDB]) -> None:
    """Acceptance #90: the failure has to be visible to the approver."""
    client, db = env
    db.request[0] = (
        *db.request[0][:10],
        [],
        None,
        "GitHub refused the comparison (gh api exited 127)",
        "2026-01-01 00:05:00+00:00",
    )
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")

    assert response.status_code == 200
    assert "The diff could not be produced" in response.text
    assert "gh api exited 127" in response.text


def test_the_run_timeline_renders_the_answer_as_markdown(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    db.events = [
        (
            7,
            "run.end",
            "agent",
            "orchestrator",
            {
                "run_id": RUN,
                "outcome": "completed",
                "answer": (
                    "## Restart\n\nUse **bold** and `code`.\n\n"
                    "<script>alert(1)</script>\n\n[x](javascript:alert(1))"
                ),
                "citation_ids": ["chunk-1", "chunk-2"],
                "safety_flags": [],
            },
            "now",
        )
    ]
    _login(client)
    response = client.get(f"/runs/{RUN}")
    assert response.status_code == 200
    assert "<h2>Restart</h2>" in response.text
    assert "<strong>bold</strong>" in response.text
    assert "<code>code</code>" in response.text
    # The answer is model output: no raw HTML and no javascript: link survives.
    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text
    assert 'href="javascript:' not in response.text
    # Metadata is a two-column table (label, value), the run id is the page,
    # and arrays stay inline.
    assert '<table class="payload">' in response.text
    assert "<tr><td>outcome</td><td>completed</td></tr>" in response.text
    assert "<td>run_id</td>" not in response.text
    assert "chunk-1, chunk-2" in response.text


def test_a_tool_stream_renders_verbatim_and_escaped(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    db.events = [
        (
            8,
            "tool.call",
            "agent",
            "docker",
            {"tool": "read_logs", "stdout": "line one\n<script>x</script>"},
            "now",
        )
    ]
    _login(client)
    response = client.get(f"/runs/{RUN}")
    assert response.status_code == 200
    assert "<pre>line one\n&lt;script&gt;x&lt;/script&gt;</pre>" in response.text
    assert "<script>x</script>" not in response.text


FRAMING = {
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


def _assert_refuses_framing(response: Any) -> None:
    for header, expected in FRAMING.items():
        assert response.headers[header] == expected, header
    csp = response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp
    assert "form-action 'self'" in csp
    # A deny-by-default source list, not a handful of refusals (#305).
    assert "default-src 'none'" in csp
    assert "style-src 'unsafe-inline'" in csp


@pytest.mark.parametrize(
    "path",
    ["/", "/runs", "/approvals", f"/approvals/{REQUEST}", "/audit", f"/runs/{RUN}"],
)
def test_every_console_view_refuses_framing(env: tuple[TestClient, FakeDB], path: str) -> None:
    """A framed approval page is a T1 write decided by a decoy click."""
    client, _ = env
    _login(client)

    response = client.get(path)

    assert response.status_code == 200, path
    _assert_refuses_framing(response)


def test_the_login_redirect_refuses_framing(env: tuple[TestClient, FakeDB]) -> None:
    """A redirect is also a response a framing page can follow."""
    client, _ = env

    response = client.get("/runs", follow_redirects=False)

    assert response.status_code == 303
    _assert_refuses_framing(response)


def test_a_decision_post_refuses_framing(env: tuple[TestClient, FakeDB]) -> None:
    client, _ = env
    _login(client)

    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"decision": "approve", "reason": "ok"},
        follow_redirects=False,
    )

    _assert_refuses_framing(response)


def test_a_refusal_refuses_framing(env: tuple[TestClient, FakeDB]) -> None:
    """The 403 a wrong role gets is still a page: it must not be framable either."""
    client, _ = env
    _login(client, roles=["nobody"])

    response = client.get("/runs")

    assert response.status_code == 403
    _assert_refuses_framing(response)


def test_decide_requires_csrf(env: tuple[TestClient, FakeDB]) -> None:
    client, _ = env
    _login(client)
    response = client.post(
        f"/approvals/{REQUEST}/decide", data={"decision": "approve", "reason": "ok"}
    )
    assert response.status_code == 403


def test_decide_requires_the_approver_role(env: tuple[TestClient, FakeDB]) -> None:
    client, _ = env
    _login(client, roles=["operator"])
    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "ok"},
    )
    assert response.status_code == 403


def test_decide_requires_a_reason(env: tuple[TestClient, FakeDB]) -> None:
    client, _ = env
    _login(client)
    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": " "},
    )
    assert response.status_code == 400


def test_nobody_approves_their_own_request(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    db.request[0] = (*db.request[0][:7], "user-carol", *db.request[0][8:])
    _login(client, sub="user-carol")
    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "ok"},
    )
    assert response.status_code == 403


def test_decide_forwarded_to_the_api_with_the_user_token(
    env: tuple[TestClient, FakeDB], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = env
    _login(client)
    seen: dict[str, Any] = {}

    class Reply:
        status = 200

        def read(self) -> bytes:
            return b'{"approved": true}'

        def __enter__(self) -> Reply:
            return self

        def __exit__(self, *_: Any) -> None:
            return None

    def fake(request: Any, timeout: Any = None) -> Reply:
        seen["url"] = request.full_url
        seen["headers"] = dict(request.header_items())
        seen["body"] = request.data
        return Reply()

    monkeypatch.setattr(net, "urlopen", fake)
    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "looks fine"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert seen["url"] == "http://api.test/approvals"
    assert seen["headers"]["Authorization"] == "Bearer user-access-token"
    assert b'"approved": true' in seen["body"]


def test_an_oversize_reason_is_refused_before_the_api(
    env: tuple[TestClient, FakeDB], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = env
    _login(client)
    called: list[str] = []
    monkeypatch.setattr(
        net, "urlopen", lambda request, timeout=None: called.append(request.full_url)
    )

    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={
            "csrf": "csrf-value",
            "decision": "approve",
            "reason": "x" * (MAX_REASON_CHARS + 1),
        },
    )

    assert response.status_code == 400
    assert called == [], "the oversize text must not be forwarded"


def test_audit_search_passes_the_filters_through(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    _login(client, roles=["viewer"])
    response = client.get("/audit", params={"event_type": "policy.decision", "q": "requires"})
    assert response.status_code == 200
    _, params = db.statements[-1]
    assert params == ("policy.decision", "policy.decision", "", "%%", "requires", "%requires%")


def test_runs_sort_uses_only_whitelisted_columns(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    _login(client, roles=["operator"])
    assert client.get("/runs", params={"sort": "user", "dir": "asc"}).status_code == 200
    sql, _ = db.statements[-1]
    assert sql.endswith("ORDER BY user_id ASC LIMIT 100")


def test_unknown_sort_falls_back_and_never_reaches_sql(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    _login(client, roles=["operator"])
    client.get("/runs", params={"sort": "id; DROP TABLE runs", "dir": "asc"})
    sql, _ = db.statements[-1]
    assert sql.endswith("ORDER BY created_at ASC LIMIT 100")
    assert "DROP" not in sql


def test_runs_filters_reach_the_query(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    _login(client, roles=["operator"])
    client.get("/runs", params={"user": "alice", "status": "created"})
    sql, params = db.statements[-1]
    assert "user_id ILIKE" in sql and "status ILIKE" in sql
    assert "%alice%" in params and "%created%" in params


def test_audit_filters_and_sort(env: tuple[TestClient, FakeDB]) -> None:
    client, db = env
    _login(client, roles=["viewer"])
    client.get("/audit", params={"actor": "carol", "sort": "event", "dir": "asc"})
    sql, params = db.statements[-1]
    assert sql.endswith("ORDER BY event_type ASC LIMIT 100")
    assert "%carol%" in params


def test_login_redirects_with_pkce(env: tuple[TestClient, FakeDB]) -> None:
    client, _ = env
    response = client.get("/login", follow_redirects=False)
    assert response.status_code == 303
    location = response.headers["location"]
    assert "client_id=citadel-console" in location
    assert "code_challenge_method=S256" in location
    assert ui_app.LOGIN_COOKIE in response.cookies


class FakeVerifier:
    """The fake verifier: the old token is expired, only the rotated one verifies."""

    def verify(self, token: str) -> Principal:
        if token != "refreshed-access-token":
            raise IdentityError("token rejected: expired")
        return Principal("user-carol", "lab-a", frozenset({"approver"}))


class Reply:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> Reply:
        return self

    def __exit__(self, *_: Any) -> None:
        return None


def _keycloak(
    monkeypatch: pytest.MonkeyPatch,
    db: FakeDB,
    *,
    refreshed: bool,
    calls: list[str],
    cookie_secure: bool = False,
) -> TestClient:
    """A console whose Keycloak and API both answer through one fake transport."""

    monkeypatch.setattr(ui_app, "tenant_connection", db.connect)

    def fake(request: Any, timeout: Any = None) -> Reply:
        calls.append(request.full_url)
        if "openid-connect/token" in request.full_url:
            if not refreshed:
                raise urllib.error.HTTPError(request.full_url, 400, "revoked", {}, None)  # type: ignore[arg-type]
            return Reply(
                200,
                b'{"access_token":"refreshed-access-token",'
                b'"refresh_token":"rotated-refresh-token","expires_in":300}',
            )
        return Reply(200, b'{"approved": true}')

    monkeypatch.setattr(net, "urlopen", fake)
    app = ui_app.create_app(
        dsn="postgres://fake",
        api_url="http://api.test",
        session_key=KEY,
        internal_issuer="http://keycloak:8080/realms/citadel",
        client_id="citadel-console",
        verifier=cast(KeycloakVerifier, FakeVerifier()),
        cookie_secure=cookie_secure,
    )
    client = TestClient(app)
    cookie_name = f"{ui_app.SECURE_PREFIX}{ui_app.COOKIE}" if cookie_secure else ui_app.COOKIE
    client.cookies.set(
        cookie_name,
        session(access_token="user-access-token", access_exp=int(time.time()) - 1),
    )
    return client


def test_an_expired_access_token_is_refreshed_at_submit(
    env: tuple[TestClient, FakeDB], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reviewer sat past the token lifetime; the submit still goes through."""
    _, db = env
    calls: list[str] = []
    client = _keycloak(monkeypatch, db, refreshed=True, calls=calls)

    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "looks fine"},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert any("openid-connect/token" in url for url in calls)
    assert ui_app.COOKIE in response.cookies
    claims = jwt.decode(response.cookies[ui_app.COOKIE], KEY, algorithms=["HS256"])
    assert claims["access_token"] == "refreshed-access-token"
    assert claims["refresh_token"] == "rotated-refresh-token"
    assert claims["access_exp"] > time.time()


def test_a_refreshed_session_cookie_is_host_prefixed_and_secure(
    env: tuple[TestClient, FakeDB], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refresh path sets the same hardened cookie the callback does."""
    _, db = env
    calls: list[str] = []
    client = _keycloak(monkeypatch, db, refreshed=True, calls=calls, cookie_secure=True)

    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "looks fine"},
        follow_redirects=False,
    )

    assert response.status_code == 303
    header = response.headers["set-cookie"]
    assert "__Host-citadel_console=" in header
    assert "Secure" in header
    assert "HttpOnly" in header
    assert "Path=/" in header


def test_secure_cookies_are_the_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset means Secure: the only way to relax it is to say so."""
    monkeypatch.delenv("CITADEL_CONSOLE_COOKIE_SECURE", raising=False)
    app = ui_app.create_app(
        dsn="postgres://fake",
        api_url="http://api.test",
        session_key=KEY,
        issuer="https://sso.example/realms/citadel",
        client_id="citadel-console",
        redirect_uri="https://console.example/callback",
    )

    response = TestClient(app).get("/login", follow_redirects=False)

    assert response.status_code == 303
    header = response.headers["set-cookie"]
    assert "__Host-citadel_login=" in header
    assert "Secure" in header
    assert "HttpOnly" in header
    assert "Path=/" in header


def test_an_unconfigured_console_refuses_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No issuer, JWKS, client or redirect: a 503, never a guessed default."""
    for name in (
        "KEYCLOAK_ISSUER",
        "KEYCLOAK_JWKS_URL",
        "CITADEL_CONSOLE_CLIENT_ID",
        "CITADEL_CONSOLE_REDIRECT_URI",
    ):
        monkeypatch.delenv(name, raising=False)
    app = ui_app.create_app(dsn="postgres://fake", api_url="http://api.test", session_key=KEY)

    response = TestClient(app).get("/login", follow_redirects=False)

    assert response.status_code == 503
    assert "is not set" in response.text


def test_a_revoked_sso_session_ends_the_console_session(
    env: tuple[TestClient, FakeDB], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refresh must not outlive revocation: a refused grant is a re-login."""
    _, db = env
    calls: list[str] = []
    client = _keycloak(monkeypatch, db, refreshed=False, calls=calls)

    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "looks fine"},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/login"
    assert not any(url.endswith("/approvals") for url in calls)


def test_one_jwks_client_per_console(
    env: tuple[TestClient, FakeDB],
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: Any,
) -> None:
    """The refresh path reuses one verifier, so the JWKS is fetched once (#368)."""
    built: list[str] = []
    fetched: list[str] = []
    public = rsa_key.public_key()

    class Keys:
        """Stands in for PyJWKClient and counts its own construction."""

        def __init__(self, url: str, cache_keys: bool = True) -> None:
            built.append(url)

        def get_signing_key_from_jwt(self, token: str) -> Any:
            fetched.append(token)
            return SimpleNamespace(key=public)

    token = user_token(rsa_key, sub="user-carol", roles=["approver"])

    def fake(request: Any, timeout: Any = None) -> Reply:
        if "openid-connect/token" in request.full_url:
            return Reply(200, json.dumps({"access_token": token, "expires_in": 300}).encode())
        return Reply(200, b'{"approved": true}')

    monkeypatch.setattr(net, "urlopen", fake)
    monkeypatch.setattr(jwt, "PyJWKClient", Keys)
    app = ui_app.create_app(
        dsn="postgres://fake",
        api_url="http://api.test",
        session_key=KEY,
        internal_issuer="http://keycloak:8080/realms/citadel",
        issuer="http://keycloak.test/realms/citadel",
        audience="citadel-agent",
        jwks_url="http://keycloak:8080/realms/citadel/protocol/openid-connect/certs",
        client_id="citadel-console",
        cookie_secure=False,
    )
    for _ in range(3):
        # A fresh cookie jar, so each request starts from an expired access token.
        client = TestClient(app)
        client.cookies.set(ui_app.COOKIE, session(access_exp=int(time.time()) - 1))
        response = client.post(
            f"/approvals/{REQUEST}/decide",
            data={"csrf": "csrf-value", "decision": "approve", "reason": "looks fine"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] != "/login"

    assert len(built) == 1
    assert len(fetched) == 3


def test_the_callback_refuses_when_identity_is_unconfigured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing issuer or JWKS answers 503 before any token is trusted."""
    for name in ("KEYCLOAK_ISSUER", "KEYCLOAK_JWKS_URL"):
        monkeypatch.delenv(name, raising=False)

    def fake(request: Any, timeout: Any = None) -> Reply:
        return Reply(200, b'{"access_token":"token","refresh_token":"r","expires_in":300}')

    monkeypatch.setattr(net, "urlopen", fake)
    app = ui_app.create_app(
        dsn="postgres://fake",
        api_url="http://api.test",
        session_key=KEY,
        internal_issuer="http://keycloak:8080/realms/citadel",
        client_id="citadel-console",
        redirect_uri="http://console.test/callback",
        cookie_secure=False,
    )
    client = TestClient(app)
    client.cookies.set(
        ui_app.LOGIN_COOKIE,
        jwt.encode(
            {"state": "s", "verifier": "v", "exp": int(time.time()) + 300},
            KEY,
            algorithm="HS256",
        ),
    )

    response = client.get("/callback", params={"code": "c", "state": "s"})

    assert response.status_code == 503
    assert "KEYCLOAK_ISSUER is not set" in response.text
