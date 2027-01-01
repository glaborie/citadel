"""Console views: session gating, CSRF, and who may decide what.

The Keycloak redirect itself is not exercised here; the session cookie is
signed directly so the tests drive the same routes a logged-in browser would.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
from types import SimpleNamespace
from typing import Any, cast

import jwt
import pytest
from fastapi.testclient import TestClient

from citadel import net
from citadel.identity import IdentityError, KeycloakVerifier, Principal
from citadel.limits import MAX_REASON_CHARS
from citadel.reads import AUDIT_SORTS, RUN_SORTS
from citadel.ui import app as ui_app
from tests.conftest import user_token

KEY = "test-session-key-0123456789abcdef"
RUN = "11111111-1111-1111-1111-111111111111"
REQUEST = "22222222-2222-2222-2222-222222222222"


class FakeAPI:
    """The API the console talks to: canned reads and one recorded decision POST.

    The console holds no connection of its own any more (#248), so this is the
    whole data plane its tests need: an unexpected URL fails the test that
    reached it, the way an unexpected statement used to.
    """

    def __init__(self) -> None:
        self.requests: list[str] = []
        self.headers: list[str] = []
        self.decisions: list[dict[str, Any]] = []
        self.runs = [
            {
                "id": RUN,
                "tenant_id": "lab-a",
                "user_id": "user-alice",
                "agent_id": "docker",
                "risk_tier": "T1",
                "status": "created",
                "created_at": "2026-01-01",
                "planned": False,
            }
        ]
        self.approval = self._row()
        self.pending = [self._row()]
        self.events = [
            {
                "seq": 1,
                "event_type": "policy.decision",
                "actor_type": "agent",
                "actor_id": "docker",
                "payload": {"decision": "requires_approval"},
                "created_at": "now",
            }
        ]
        self.calls = [{"tool": "restart_service", "status": "executed", "created_at": "now"}]

    @staticmethod
    def _row() -> dict[str, Any]:
        return {
            "id": REQUEST,
            "run_id": RUN,
            "tool": "restart_service",
            "agent_id": "docker",
            "arguments": {"service": "checkout-api"},
            "tier": "T1",
            "rule_id": "policy.tier_requires_approval",
            "requested_by": "user-alice",
            "status": "pending",
            "created_at": "2026-01-01",
            "content_flags": [],
            "diff": None,
            "diff_error": None,
            "expires_at": "2026-01-01 00:05:00+00:00",
        }

    def __call__(self, request: Any, timeout: Any = None) -> Reply:
        url = request.full_url
        self.requests.append(url)
        self.headers.append(request.get_header("Authorization", ""))
        path = urllib.parse.urlparse(url).path
        if request.get_method() == "POST" and path == "/approvals":
            self.decisions.append(json.loads(request.data))
            return Reply(200, b'{"approved": true}')
        if path == "/runs":
            return Reply(200, json.dumps({"runs": self.runs}).encode())
        if path == f"/runs/{RUN}/events":
            body = {"events": self.events, "tool_calls": self.calls}
            return Reply(200, json.dumps(body).encode())
        if path == "/approvals":
            return Reply(200, json.dumps({"approvals": self.pending}).encode())
        if path == f"/approvals/{REQUEST}":
            return Reply(200, json.dumps(self.approval).encode())
        if path == "/audit":
            return Reply(200, json.dumps({"events": self.events}).encode())
        raise AssertionError(f"unexpected API call: {request.get_method()} {url}")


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
def env(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, FakeAPI]:
    api = FakeAPI()
    monkeypatch.setattr(net, "urlopen", api)
    # Plain-http TestClient: the cookie flag is exercised by its own tests, and
    # the rest of the suite logs in by setting the unprefixed cookie directly.
    app = ui_app.create_app(
        api_url="http://api.test",
        session_key=KEY,
        issuer="http://keycloak.test/realms/citadel",
        client_id="citadel-console",
        redirect_uri="http://console.test/callback",
        cookie_secure=False,
    )
    return TestClient(app), api


def _login(client: TestClient, **overrides: Any) -> None:
    client.cookies.set(ui_app.COOKIE, session(**overrides))


def _query(url: str) -> dict[str, list[str]]:
    """The query the console sent, so a test reads it instead of the SQL it built."""
    return urllib.parse.parse_qs(urllib.parse.urlparse(url).query)


def test_no_session_redirects_to_login(env: tuple[TestClient, FakeAPI]) -> None:
    client, _ = env
    response = client.get("/runs", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_expired_session_redirects_to_login(env: tuple[TestClient, FakeAPI]) -> None:
    client, _ = env
    _login(client, exp=int(time.time()) - 1)
    assert client.get("/runs", follow_redirects=False).status_code == 303


def test_unknown_role_is_refused(env: tuple[TestClient, FakeAPI]) -> None:
    client, _ = env
    _login(client, roles=["nobody"])
    assert client.get("/runs").status_code == 403


def test_runs_list_is_tenant_scoped(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    _login(client, roles=["operator"])
    response = client.get("/runs")
    assert response.status_code == 200
    assert "11111111" in response.text
    # The token scopes the read, and it is the approver's own: the console has no
    # credential of its own to send (#248).
    assert any(url.startswith("http://api.test/runs?") for url in api.requests)
    assert set(api.headers) == {"Bearer user-access-token"}


def test_a_planned_run_is_marked_and_partial_is_distinct(
    env: tuple[TestClient, FakeAPI],
) -> None:
    client, api = env
    api.runs[0].update(planned=True, status="partial")
    _login(client, roles=["operator"])

    response = client.get("/runs")

    assert "docker · plan" in response.text
    assert '<span class="partial">partial</span>' in response.text


def _event(seq: int, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq": seq,
        "event_type": event_type,
        "actor_type": "agent",
        "actor_id": "orchestrator",
        "payload": payload,
        "created_at": "now",
    }


def _planned_events(gate: str, node_outcome: str, end: str) -> list[dict[str, Any]]:
    return [
        _event(
            1,
            "plan.created",
            {
                "planner_pack": "planner-1.1.0",
                "nodes": [
                    {"id": "diagnose", "agent": "docker", "depends_on": []},
                    {
                        "id": "file-issue",
                        "agent": "github",
                        "depends_on": ["diagnose"],
                    },
                ],
                "candidates": ["docker", "github"],
            },
        ),
        _event(
            2,
            "plan.step",
            {"node_id": "diagnose", "agent": "docker", "outcome": "completed"},
        ),
        _event(
            3,
            "plan.gate",
            {
                "node_id": "file-issue",
                "decision": gate,
                "reason": "the fault warrants an issue" if gate == "run" else "nothing to file",
            },
        ),
        _event(
            4,
            "plan.step",
            {"node_id": "file-issue", "agent": "github", "outcome": node_outcome},
        ),
        _event(5, "run.end", {"outcome": end, "citation_ids": [], "safety_flags": []}),
    ]


def test_the_run_view_renders_the_plan_in_order(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    api.events = _planned_events(gate="run", node_outcome="denied", end="partial")
    _login(client, roles=["operator"])

    response = client.get(f"/runs/{RUN}")

    assert response.status_code == 200
    assert "<h2>Plan</h2>" in response.text
    assert response.text.index("diagnose") < response.text.index("file-issue")
    assert "<td>file-issue</td><td>github</td><td>run</td><td>denied</td>" in response.text
    assert "the fault warrants an issue" in response.text
    assert "<td>outcome</td><td>partial</td>" in response.text


def test_a_gate_skip_reads_as_completed(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    api.events = _planned_events(gate="skip", node_outcome="skipped", end="completed")
    _login(client, roles=["operator"])

    response = client.get(f"/runs/{RUN}")

    assert "<td>skipped</td>" in response.text
    assert "nothing to file" in response.text
    assert '<span class="partial">partial</span>' not in response.text


def test_argument_preview_is_escaped(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    api.approval["arguments"] = {"note": "<script>alert(1)</script>"}
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")
    assert response.status_code == 200
    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;" in response.text


def test_the_pending_list_shows_the_content_flags(
    env: tuple[TestClient, FakeAPI],
) -> None:
    """The approver scans the list; the taint has to be visible there, not only in detail."""
    client, api = env
    api.pending = [{**api.approval, "content_flags": ["untrusted_external", "prompt_injection"]}]
    _login(client)
    response = client.get("/approvals")
    assert response.status_code == 200
    assert "prompt_injection" in response.text
    assert "untrusted_external" in response.text


def test_reading_the_list_decides_nothing(env: tuple[TestClient, FakeAPI]) -> None:
    """#245: expiry follows the workflow's timer, not whoever opened the page.

    The console used to flip a stale row to `expired` inside the GET handler, so
    the pending count depended on the last reader and a row could be expired by
    a process whose TTL setting differed from the worker's.
    """
    client, api = env
    _login(client)

    assert client.get("/approvals").status_code == 200
    assert client.get(f"/approvals/{REQUEST}").status_code == 200

    assert api.decisions == [], "a read must not decide anything"


def test_the_detail_view_warns_on_prompt_injection(env: tuple[TestClient, FakeAPI]) -> None:
    """ADR-028: the one fact that should make the approver suspicious, where they cannot miss it."""
    client, api = env
    api.approval = {
        **api.approval,
        "content_flags": ["untrusted_external", "prompt_injection"],
    }
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")
    assert response.status_code == 200
    assert "flagged prompt_injection" in response.text
    assert "Content flags" in response.text


def test_a_clean_row_shows_no_flags_and_no_warning(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")
    assert response.status_code == 200
    assert "flagged prompt_injection" not in response.text


def test_the_detail_view_renders_the_diff(env: tuple[TestClient, FakeAPI]) -> None:
    """ADR-009: the approver reads the change, not only the arguments naming it."""
    client, api = env
    api.approval = {
        **api.approval,
        "tool": "open_remediation_pr",
        "agent_id": "github",
        "arguments": {"repo": "acme/infra", "base": "main", "head": "fix/oom"},
        "diff": "--- a/restart-policy.yml\n+++ b/restart-policy.yml\n+restart: always\n",
    }
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")

    assert response.status_code == 200
    assert "<h2>Diff</h2>" in response.text
    assert "+restart: always" in response.text


def test_the_diff_is_escaped(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    api.approval = {**api.approval, "diff": "+<script>alert(1)</script>"}
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")

    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;" in response.text


def test_a_missing_diff_is_stated_not_silently_omitted(env: tuple[TestClient, FakeAPI]) -> None:
    """Acceptance #90: the failure has to be visible to the approver."""
    client, api = env
    api.approval = {
        **api.approval,
        "diff": None,
        "diff_error": "GitHub refused the comparison (gh api exited 127)",
    }
    _login(client)
    response = client.get(f"/approvals/{REQUEST}")

    assert response.status_code == 200
    assert "The diff could not be produced" in response.text
    assert "gh api exited 127" in response.text


def test_the_run_timeline_renders_the_answer_as_markdown(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    api.events = [
        {
            "seq": 7,
            "event_type": "run.end",
            "actor_type": "agent",
            "actor_id": "orchestrator",
            "payload": {
                "run_id": RUN,
                "outcome": "completed",
                "answer": (
                    "## Restart\n\nUse **bold** and `code`.\n\n"
                    "<script>alert(1)</script>\n\n[x](javascript:alert(1))"
                ),
                "citation_ids": ["chunk-1", "chunk-2"],
                "safety_flags": [],
            },
            "created_at": "now",
        }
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


def test_a_tool_stream_renders_verbatim_and_escaped(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    api.events = [
        {
            "seq": 8,
            "event_type": "tool.call",
            "actor_type": "agent",
            "actor_id": "docker",
            "payload": {"tool": "read_logs", "stdout": "line one\n<script>x</script>"},
            "created_at": "now",
        }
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
def test_every_console_view_refuses_framing(env: tuple[TestClient, FakeAPI], path: str) -> None:
    """A framed approval page is a T1 write decided by a decoy click."""
    client, _ = env
    _login(client)

    response = client.get(path)

    assert response.status_code == 200, path
    _assert_refuses_framing(response)


def test_the_login_redirect_refuses_framing(env: tuple[TestClient, FakeAPI]) -> None:
    """A redirect is also a response a framing page can follow."""
    client, _ = env

    response = client.get("/runs", follow_redirects=False)

    assert response.status_code == 303
    _assert_refuses_framing(response)


def test_a_decision_post_refuses_framing(env: tuple[TestClient, FakeAPI]) -> None:
    client, _ = env
    _login(client)

    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"decision": "approve", "reason": "ok"},
        follow_redirects=False,
    )

    _assert_refuses_framing(response)


def test_a_refusal_refuses_framing(env: tuple[TestClient, FakeAPI]) -> None:
    """The 403 a wrong role gets is still a page: it must not be framable either."""
    client, _ = env
    _login(client, roles=["nobody"])

    response = client.get("/runs")

    assert response.status_code == 403
    _assert_refuses_framing(response)


def test_logout_is_a_post_with_csrf(env: tuple[TestClient, FakeAPI]) -> None:
    client, _ = env
    _login(client)
    assert client.get("/logout", follow_redirects=False).status_code == 405
    refused = client.post("/logout", data={"csrf": "wrong"})
    assert refused.status_code == 403
    assert client.cookies.get(ui_app.COOKIE) is not None

    done = client.post("/logout", data={"csrf": "csrf-value"}, follow_redirects=False)
    assert done.status_code == 303
    assert done.headers["location"] == "/login"
    assert "Max-Age=0" in done.headers["set-cookie"]


def test_the_nav_logout_carries_the_session_csrf(
    env: tuple[TestClient, FakeAPI],
) -> None:
    client, _ = env
    _login(client)
    page = client.get("/runs").text
    assert '<form class="logout" method="post" action="/logout">' in page
    assert 'name="csrf" value="csrf-value"' in page


def test_decide_requires_csrf(env: tuple[TestClient, FakeAPI]) -> None:
    client, _ = env
    _login(client)
    response = client.post(
        f"/approvals/{REQUEST}/decide", data={"decision": "approve", "reason": "ok"}
    )
    assert response.status_code == 403


def test_decide_requires_the_approver_role(env: tuple[TestClient, FakeAPI]) -> None:
    client, _ = env
    _login(client, roles=["operator"])
    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "ok"},
    )
    assert response.status_code == 403


def test_decide_requires_a_reason(env: tuple[TestClient, FakeAPI]) -> None:
    client, _ = env
    _login(client)
    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": " "},
    )
    assert response.status_code == 400


def test_nobody_approves_their_own_request(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    api.approval = {**api.approval, "requested_by": "user-carol"}
    _login(client, sub="user-carol")
    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "ok"},
    )
    assert response.status_code == 403


def test_decide_forwarded_to_the_api_with_the_user_token(
    env: tuple[TestClient, FakeAPI], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = env
    _login(client)
    seen: dict[str, Any] = {}

    class Reply:
        status = 200

        def __init__(self, body: bytes = b'{"approved": true}') -> None:
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> Reply:
            return self

        def __exit__(self, *_: Any) -> None:
            return None

    def fake(request: Any, timeout: Any = None) -> Reply:
        if request.get_method() == "GET":
            return Reply(json.dumps(FakeAPI().approval).encode())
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


def test_a_timed_out_decision_says_it_may_have_been_recorded(
    env: tuple[TestClient, FakeAPI], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow DLP gate must not turn into a 500 that invites a blind retry (#530)."""
    client, api = env
    _login(client)
    timeouts: list[Any] = []

    def slow(request: Any, timeout: Any = None) -> Any:
        if request.get_method() == "POST":
            timeouts.append(timeout)
            raise TimeoutError("timed out")
        return api(request, timeout=timeout)

    monkeypatch.setattr(net, "urlopen", slow)
    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "looks fine"},
    )

    assert response.status_code == 502
    assert "may have been recorded" in response.text
    assert timeouts == [ui_app.DECISION_TIMEOUT_SECONDS]
    assert ui_app.DECISION_TIMEOUT_SECONDS >= 70


def test_an_oversize_reason_is_refused_before_the_api(
    env: tuple[TestClient, FakeAPI], monkeypatch: pytest.MonkeyPatch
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


def test_audit_search_passes_the_filters_through(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    _login(client, roles=["viewer"])
    response = client.get("/audit", params={"event_type": "policy.decision", "q": "requires"})
    assert response.status_code == 200
    query = _query(api.requests[-1])
    assert query["event_type"] == ["policy.decision"]
    assert query["q"] == ["requires"]


def test_the_console_passes_the_sort_and_direction_through(
    env: tuple[TestClient, FakeAPI],
) -> None:
    """The API holds the whitelist; the console only forwards what it was given."""
    client, api = env
    _login(client, roles=["operator"])
    assert client.get("/runs", params={"sort": "user", "dir": "asc"}).status_code == 200
    query = _query(api.requests[-1])
    assert query["sort"] == ["user"]
    assert query["dir"] == ["asc"]


def test_every_sort_the_console_offers_is_one_the_api_accepts(
    env: tuple[TestClient, FakeAPI],
) -> None:
    """One whitelist, two processes (#248): a header link cannot name a stray key."""
    client, _ = env
    _login(client, roles=["operator"])
    for path, allowed in (("/runs", RUN_SORTS), ("/audit", AUDIT_SORTS)):
        page = client.get(path)
        keys = set(re.findall(r"[?&]sort=([a-z]+)", page.text))
        assert keys, path
        assert keys <= set(allowed), path


def test_runs_filters_reach_the_query(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    _login(client, roles=["operator"])
    client.get("/runs", params={"user": "alice", "status": "created"})
    query = _query(api.requests[-1])
    assert query["user"] == ["alice"]
    assert query["status"] == ["created"]


def test_audit_filters_and_sort(env: tuple[TestClient, FakeAPI]) -> None:
    client, api = env
    _login(client, roles=["viewer"])
    client.get("/audit", params={"actor": "carol", "sort": "event", "dir": "asc"})
    query = _query(api.requests[-1])
    assert query["actor"] == ["carol"]
    assert query["sort"] == ["event"]
    assert query["dir"] == ["asc"]


def test_login_redirects_with_pkce(env: tuple[TestClient, FakeAPI]) -> None:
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
    api: FakeAPI,
    *,
    refreshed: bool,
    calls: list[str],
    cookie_secure: bool = False,
) -> TestClient:
    """A console whose Keycloak and API both answer through one fake transport."""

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
        return api(request)

    monkeypatch.setattr(net, "urlopen", fake)
    app = ui_app.create_app(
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
    env: tuple[TestClient, FakeAPI], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reviewer sat past the token lifetime; the submit still goes through."""
    _, api = env
    calls: list[str] = []
    client = _keycloak(monkeypatch, api, refreshed=True, calls=calls)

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
    env: tuple[TestClient, FakeAPI], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refresh path sets the same hardened cookie the callback does."""
    _, api = env
    calls: list[str] = []
    client = _keycloak(monkeypatch, api, refreshed=True, calls=calls, cookie_secure=True)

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
    app = ui_app.create_app(api_url="http://api.test", session_key=KEY)

    response = TestClient(app).get("/login", follow_redirects=False)

    assert response.status_code == 503
    assert "is not set" in response.text


def test_a_revoked_sso_session_ends_the_console_session(
    env: tuple[TestClient, FakeAPI], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refresh must not outlive revocation: a refused grant is a re-login."""
    _, api = env
    calls: list[str] = []
    client = _keycloak(monkeypatch, api, refreshed=False, calls=calls)

    response = client.post(
        f"/approvals/{REQUEST}/decide",
        data={"csrf": "csrf-value", "decision": "approve", "reason": "looks fine"},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/login"
    assert not any(url.endswith("/approvals") for url in calls)


def test_one_jwks_client_per_console(
    env: tuple[TestClient, FakeAPI],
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
        return FakeAPI()(request)

    monkeypatch.setattr(net, "urlopen", fake)
    monkeypatch.setattr(jwt, "PyJWKClient", Keys)
    app = ui_app.create_app(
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


def test_the_callback_hides_token_verification_detail(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """#537: the verifier's detail is logged, and the browser gets one constant."""
    monkeypatch.setenv("CITADEL_CONSOLE_COOKIE_SECURE", "0")

    def fake(request: Any, timeout: Any = None) -> Reply:
        return Reply(200, b'{"access_token":"bad","expires_in":300}')

    monkeypatch.setattr(net, "urlopen", fake)
    app = ui_app.create_app(
        api_url="http://api.test",
        session_key=KEY,
        internal_issuer="http://keycloak:8080/realms/citadel",
        client_id="citadel-console",
        verifier=cast(KeycloakVerifier, FakeVerifier()),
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

    assert response.status_code == 401
    assert response.json()["detail"] == "token rejected"
    assert "expired" not in response.text
    assert "token rejected: expired" in caplog.text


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
