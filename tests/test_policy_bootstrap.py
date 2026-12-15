"""Issue #273: `make policy-bootstrap` reads the admin password from its mount.

The target ran `docker compose exec api` and read `KEYCLOAK_ADMIN_USER` and
`KEYCLOAK_ADMIN_PASSWORD` from the environment. The api stopped carrying them
when credentials left `Config.Env` (#221), so the documented repair for the
policy tuples could not run at all, and every tool added to the catalog after
the last bootstrap stayed denied.
"""

from __future__ import annotations

import json
import pathlib
from types import SimpleNamespace
from typing import Any

import pytest
from openfga_sdk.client.models import ClientTuple

from citadel.policy import PolicyError, bootstrap, documents


def _capture_form(monkeypatch: pytest.MonkeyPatch, seen: dict[str, str]) -> None:
    def fake(url: str, fields: dict[str, str]) -> dict[str, object]:
        seen.update(fields)
        return {"access_token": "token-from-keycloak"}

    monkeypatch.setattr(bootstrap, "_post_form", fake)


def test_admin_token_sends_the_password_from_the_mounted_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    password_file = tmp_path / "keycloak_admin_password"
    password_file.write_text("mounted-admin-password\n", encoding="ascii")
    monkeypatch.setenv("KEYCLOAK_ADMIN_USER", "admin")
    monkeypatch.setenv("KEYCLOAK_ADMIN_PASSWORD_FILE", str(password_file))
    monkeypatch.delenv("KEYCLOAK_ADMIN_PASSWORD", raising=False)
    seen: dict[str, str] = {}
    _capture_form(monkeypatch, seen)

    assert bootstrap.admin_token() == "token-from-keycloak"
    assert seen["username"] == "admin"
    assert seen["password"] == "mounted-admin-password", (
        "the file is the source; a stale environment fallback must not win"
    )


def test_admin_token_refuses_to_invent_a_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEYCLOAK_ADMIN_USER", "admin")
    monkeypatch.delenv("KEYCLOAK_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("KEYCLOAK_ADMIN_PASSWORD_FILE", raising=False)

    with pytest.raises(KeyError):
        bootstrap.admin_token()


def test_document_tuples_follow_the_ingest_walk(tmp_path: pathlib.Path) -> None:
    """The URI must equal the `doc:` tag ingest writes, so the corpus is the walk."""
    (tmp_path / "runbooks").mkdir()
    (tmp_path / "runbooks" / "restart.md").write_text("restart the service", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("notes", encoding="utf-8")

    tuples = bootstrap.document_tuples(tmp_path)

    assert {t.object for t in tuples} == {
        documents.object_id("fs:notes.txt"),
        documents.object_id("fs:runbooks/restart.md"),
    }
    assert {t.relation for t in tuples} == {"tenant"}
    assert {t.user for t in tuples} == {f"tenant:{tenant}" for tenant in bootstrap.TENANTS}
    assert len(tuples) == 2 * len(bootstrap.TENANTS), "one grant per document per tenant"


def test_no_corpus_grants_no_document(tmp_path: pathlib.Path) -> None:
    """Absent corpus is not an error: the run keeps the tenant tag, as before."""
    assert bootstrap.document_tuples(tmp_path / "absent") == []


def test_only_the_missing_tuples_are_written() -> None:
    """OpenFGA answers 400 to a write that repeats a tuple, so the documented
    idempotent repair failed after one successful run (#273)."""
    page = {
        "tuples": [
            {
                "key": {
                    "user": "agent:lab-a/docker",
                    "relation": "agent",
                    "object": "tool:lab-a/inspect_containers",
                },
                "timestamp": "2026-11-28T10:00:00Z",
            }
        ],
        "continuation_token": "",
    }
    existing = bootstrap.tuple_keys(page)
    assert existing == {("agent:lab-a/docker", "agent", "tool:lab-a/inspect_containers")}

    desired = [
        ClientTuple(user="agent:lab-a/docker", relation="agent", object=name)
        for name in ("tool:lab-a/inspect_containers", "tool:lab-a/compose_config")
    ]
    missing = bootstrap.new_tuples(desired, existing)
    assert [t.object for t in missing] == ["tool:lab-a/compose_config"]

    already_there = existing | {("agent:lab-a/docker", "agent", "tool:lab-a/compose_config")}
    assert bootstrap.new_tuples(desired, already_there) == []


def test_the_corpus_walk_skips_dotfiles(tmp_path: pathlib.Path) -> None:
    """Repository furniture is not a document, and a `.gitkeep` grant is noise."""
    (tmp_path / "a.md").write_text("a", encoding="utf-8")
    (tmp_path / ".gitkeep").write_text("", encoding="utf-8")

    assert bootstrap._document_uris(tmp_path) == ["fs:a.md"]


def test_tuples_for_covers_membership_tools_and_documents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The versioned set is what `policy-drift` compares the store against."""
    from types import SimpleNamespace

    monkeypatch.setattr(
        bootstrap, "load_catalog", lambda: {"restart_service": SimpleNamespace(agent="docker")}
    )
    subs = {"alice": "sub-alice", "carol": "sub-carol", "bob": "sub-bob"}

    triples = {(t.user, t.relation, t.object) for t in bootstrap.tuples_for(subs)}

    assert ("user:sub-alice", "member", "tenant:lab-a") in triples
    assert ("tenant:lab-a", "tenant", "agent:lab-a/docker") in triples
    assert ("tenant:lab-a", "tenant", "tool:lab-a/restart_service") in triples
    assert ("agent:lab-a/docker", "agent", "tool:lab-a/restart_service") in triples
    assert ("user:sub-bob", "member", "tenant:lab-b") in triples


class Reply:
    """An opener double: records the request, answers with one JSON body."""

    def __init__(self, body: Any) -> None:
        self.payload = json.dumps(body).encode()

    def __call__(self, request: Any, timeout: Any = None) -> Reply:
        requests.append(request)
        return self

    def __enter__(self) -> Reply:
        return self

    def __exit__(self, *_: Any) -> None:
        return None

    def read(self, limit: int = -1) -> bytes:
        return self.payload


requests: list[Any] = []


def answers(monkeypatch: pytest.MonkeyPatch, *bodies: Any) -> None:
    """Serve one body per request, in order."""
    global requests
    requests = []
    bodies_iter = iter(bodies)

    def opener(request: Any, timeout: Any = None) -> Reply:
        requests.append(request)
        return Reply(next(bodies_iter))

    monkeypatch.setattr(bootstrap, "open_url", opener)


def test_the_admin_form_is_url_encoded(monkeypatch: pytest.MonkeyPatch) -> None:
    answers(monkeypatch, {"access_token": "token"})

    assert bootstrap._post_form("http://keycloak:8080/token", {"grant_type": "password"}) == {
        "access_token": "token"
    }
    assert requests[0].data == b"grant_type=password"
    assert requests[0].get_header("Content-type") == "application/x-www-form-urlencoded"


def test_the_admin_get_presents_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    answers(monkeypatch, [{"id": "sub-a"}])

    assert bootstrap._admin_get("http://keycloak:8080", "/admin/realms/citadel/users", "tok") == [
        {"id": "sub-a"}
    ]
    assert requests[0].full_url == "http://keycloak:8080/admin/realms/citadel/users"
    assert requests[0].get_header("Authorization") == "Bearer tok"


def test_a_username_resolves_to_its_sub(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bootstrap, "_admin_get", lambda _base, _path, _token: [{"id": "sub-a"}])

    assert bootstrap.user_id("alice", "tok") == "sub-a"


def test_an_unknown_username_names_the_identity_bootstrap(monkeypatch: pytest.MonkeyPatch) -> None:
    """A tuple naming a user that does not exist is a grant to nobody."""
    monkeypatch.setattr(bootstrap, "_admin_get", lambda _base, _path, _token: [])

    with pytest.raises(PolicyError, match="bootstrap-identity.py"):
        bootstrap.user_id("nobody", "tok")


def test_every_dev_username_is_resolved_with_one_token(monkeypatch: pytest.MonkeyPatch) -> None:
    tokens: list[str] = []

    def mint() -> str:
        tokens.append("minted")
        return "tok"

    monkeypatch.setattr(bootstrap, "admin_token", mint)
    monkeypatch.setattr(bootstrap, "user_id", lambda name, _token: f"sub-{name}")

    assert bootstrap.sub_ids() == {
        "alice": "sub-alice",
        "carol": "sub-carol",
        "bob": "sub-bob",
    }
    assert tokens == ["minted"], "one admin login per run, not one per user"


def test_the_tuple_read_follows_the_continuation_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """A store read in pages is the normal case once the catalog grows; stopping at
    the first page would re-write every tuple on the next page and fail (#273)."""
    monkeypatch.setattr(bootstrap, "auth_headers", lambda: {"Authorization": "Bearer tok"})
    answers(
        monkeypatch,
        {
            "tuples": [
                {"key": {"user": "u1", "relation": "member", "object": "tenant:lab-a"}},
            ],
            "continuation_token": "page-2",
        },
        {
            "tuples": [
                {"key": {"user": "u2", "relation": "member", "object": "tenant:lab-a"}},
            ],
        },
    )

    found = bootstrap.existing_tuples("http://openfga:8080", "store-1")

    assert found == {
        ("u1", "member", "tenant:lab-a"),
        ("u2", "member", "tenant:lab-a"),
    }
    assert json.loads(requests[0].data) == {"page_size": 100}
    assert json.loads(requests[1].data) == {"page_size": 100, "continuation_token": "page-2"}
    assert requests[1].get_header("Authorization") == "Bearer tok"
    assert requests[0].full_url == "http://openfga:8080/stores/store-1/read"


class PolicyStore:
    """The OpenFGA admin surface `main` uses, without a server."""

    def __init__(self, configuration: dict[str, Any]) -> None:
        self.configuration = configuration
        self.created: list[str] = []
        self.written: list[list[ClientTuple]] = []

    def create_store(self, request: Any) -> None:
        self.created.append(request.name)

    def write_authorization_model(self, _request: Any) -> Any:
        return SimpleNamespace(authorization_model_id="model-1")

    def write_tuples(self, tuples: list[ClientTuple]) -> None:
        self.written.append(tuples)


def bootstrap_main(monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> Any:
    """`main` with the model file, the store and Keycloak all doubled."""
    model = tmp_path / "model.json"
    model.write_text(
        json.dumps({"schema_version": "1.1", "type_definitions": []}), encoding="utf-8"
    )
    monkeypatch.setattr(bootstrap, "MODEL_PATH", model)
    monkeypatch.setattr(bootstrap, "sub_ids", lambda: {"alice": "sub-alice"})
    monkeypatch.setattr(bootstrap, "configuration", lambda url, store_id=None: {"store": store_id})
    store = PolicyStore({"store": None})

    def client(configuration: dict[str, Any]) -> PolicyStore:
        store.configuration = configuration
        return store

    monkeypatch.setattr(bootstrap, "OpenFgaClient", client)
    monkeypatch.setattr(
        bootstrap,
        "tuples_for",
        lambda _subs: [
            ClientTuple(user="user:sub-alice", relation="member", object="tenant:lab-a")
        ],
    )
    return store


def test_the_first_run_creates_the_store_and_writes_the_missing_tuples(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = bootstrap_main(monkeypatch, tmp_path)
    calls: list[str] = []

    def resolve(*_args: Any) -> str:
        """Absent on the check, present after the create: that is the first run."""
        calls.append("store-1")
        if len(calls) == 1:
            raise PolicyError("missing")
        return "store-1"

    monkeypatch.setattr(bootstrap, "resolve_store_id", resolve)
    monkeypatch.setattr(bootstrap, "existing_tuples", lambda _url, _store: set())

    assert bootstrap.main() == 0

    assert store.created == ["citadel"]
    assert [[t.object for t in batch] for batch in store.written] == [["tenant:lab-a"]]
    out = capsys.readouterr().out
    assert "created store 'citadel'" in out
    assert "wrote authorization model model-1" in out
    assert "wrote 1 tuples (0 of 1 already present)" in out
    assert "OPENFGA_STORE_ID=store-1" in out


def test_a_second_run_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The target is documented as idempotent; a second run must be a no-op."""
    store = bootstrap_main(monkeypatch, tmp_path)
    monkeypatch.setattr(bootstrap, "resolve_store_id", lambda *_args: "store-1")
    monkeypatch.setattr(
        bootstrap,
        "existing_tuples",
        lambda _url, _store: {("user:sub-alice", "member", "tenant:lab-a")},
    )

    assert bootstrap.main() == 0

    assert store.created == []
    assert store.written == []
    assert "already exists" in capsys.readouterr().out
