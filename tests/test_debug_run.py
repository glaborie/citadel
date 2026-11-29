"""`make debug-run` prints a run without printing a credential.

The script exists because a run id joins four stores and only one of them holds
the task text - inside a payload that also holds a signed run token. These tests
pin the two properties that matter: the report is readable, and no credential
survives it, whichever field it hid in.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "debug-run.py"
RUN_ID = "b1130e9a-fea1-42e7-b3d9-89e6ac86c3f6"
# Assembled at runtime: a literal three-segment token in the repository is
# exactly what the secret scanners are meant to stop, and this one is a shape,
# not a credential. The redaction under test cares about the shape.
JWT = ".".join(("eyJhbGciOiJFZERTQSJ9", "eyJzdWIiOiJhbGljZSJ9", "c2lnbmF0dXJl"))


def _load() -> Any:  # noqa: ANN401 - the script module, loaded by path
    spec = importlib.util.spec_from_file_location("debug_run", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


debug_run = _load()


def _event(seq: int, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq": seq,
        "type": kind,
        "actor_type": "agent",
        "actor_id": "docker",
        "at": "2026-11-29T12:16:42Z",
        "payload": payload,
    }


def test_redacted_removes_the_run_token_and_its_neighbours() -> None:
    payload = {
        "task": "which container is running checkout-api?",
        "run_token": JWT,
        "nested": {"token": JWT, "items": [{"authorization": f"Bearer {JWT}"}]},
    }
    clean = debug_run.redacted(payload)

    assert clean["task"] == "which container is running checkout-api?"
    assert clean["run_token"] == debug_run.REDACTED
    assert clean["nested"]["token"] == debug_run.REDACTED
    assert clean["nested"]["items"][0]["authorization"] == debug_run.REDACTED
    assert JWT not in json.dumps(clean)


def test_a_credential_in_a_field_nobody_expected_is_still_removed() -> None:
    clean = debug_run.redacted({"note": JWT, "idempotency_key": "run:tool:abc"})

    assert clean["note"] == debug_run.REDACTED
    # A digest-shaped key is not a credential and must survive: it is how a
    # reader joins a retry to the call it repeats.
    assert clean["idempotency_key"] == "run:tool:abc"


def test_summarise_names_the_evidence_not_its_ids() -> None:
    line = debug_run.summarise(
        "retrieval.result",
        {
            "status": "answered",
            "source_uris": ["fs:runbooks/x.md"],
            "revisions": ["a" * 64],
            "scores": [0.987],
        },
    )
    assert "answered" in line
    assert "fs:runbooks/x.md@aaaaaaaa" in line
    assert "0.987" in line

    end = debug_run.summarise(
        "run.end",
        {"outcome": "completed", "citation_ids": ["c1"], "safety_flags": ["prompt_injection"]},
    )
    assert "completed" in end
    assert "citations=1" in end
    assert "prompt_injection" in end


def test_render_shows_the_task_the_timeline_and_no_token() -> None:
    events = [
        _event(1, "run.start", {"agent_id": "docker", "prompt_pack_version": "docker-1.1.0"}),
        _event(2, "policy.decision", {"decision": "allow", "tool": "inspect_containers"}),
        _event(
            3,
            "run.end",
            {"outcome": "completed", "citation_ids": [], "safety_flags": []},
        ),
    ]
    task = {
        "task": "which container is running checkout-api?",
        "tenant_id": "lab-a",
        "prompt_pack_version": "docker-1.1.0",
        "model_alias": "auto/best-fast",
        "entitlements": ["operator"],
        "run_token": debug_run.REDACTED,
    }
    text = debug_run.render(
        {"id": RUN_ID, "status": "completed", "agent_id": "docker", "risk_tier": "T0"},
        events,
        task,
    )

    assert f"run {RUN_ID}" in text
    assert "asked: which container is running checkout-api?" in text
    assert "timeline: 3 events" in text
    assert "allow inspect_containers" in text
    assert JWT not in text


def test_render_says_where_the_task_went_when_the_workflow_is_gone() -> None:
    events = [_event(1, "run.start", {"task_sha256": "ab" * 32, "task_chars": 40})]

    text = debug_run.render(None, events, None)

    # The ledger kept the digest, not the text: say so instead of printing a
    # blank question or failing.
    assert "workflow gone" in text
    assert "abababab" in text
    assert "task_chars=40" in text


def test_main_exits_zero_and_prints_the_report(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setattr(
        debug_run, "ledger", lambda run_id: ({"id": run_id, "status": "completed"}, [])
    )
    monkeypatch.setattr(debug_run, "workflow_input", lambda run_id: {"task": "which?"})

    assert debug_run.main(["--run", RUN_ID]) == 0
    assert "asked: which?" in capsys.readouterr().out


def test_json_mode_is_one_document_with_the_timeline_and_no_token(
    monkeypatch: Any, capsys: Any
) -> None:
    events = [
        _event(1, "run.start", {"agent_id": "docker", "task_chars": 40}),
        _event(2, "run.end", {"outcome": "completed", "citation_ids": [], "safety_flags": []}),
    ]
    task = {"task": "which container is running checkout-api?", "run_token": JWT}
    monkeypatch.setattr(
        debug_run, "ledger", lambda run_id: ({"id": run_id, "status": "completed"}, events)
    )
    monkeypatch.setattr(debug_run, "workflow_input", lambda run_id: debug_run.redacted(task))

    assert debug_run.main(["--run", RUN_ID, "--json"]) == 0
    out = capsys.readouterr().out
    doc = json.loads(out)  # one document and nothing else: no banner before it

    assert doc["run_id"] == RUN_ID
    assert doc["run"]["status"] == "completed"
    assert doc["task"]["task"] == "which container is running checkout-api?"
    assert [event["type"] for event in doc["events"]] == ["run.start", "run.end"]
    assert JWT not in out


def test_json_mode_reports_a_missing_workflow_as_null(
    monkeypatch: Any, capsys: Any
) -> None:
    events = [_event(1, "run.start", {"task_sha256": "ab" * 32, "task_chars": 40})]
    monkeypatch.setattr(debug_run, "ledger", lambda run_id: (None, events))
    monkeypatch.setattr(debug_run, "workflow_input", lambda run_id: None)

    assert debug_run.main(["--run", RUN_ID, "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)

    # The digest stays in the event; the task slot says "gone" rather than lying.
    assert doc["task"] is None
    assert doc["run"] is None
    assert doc["events"][0]["payload"]["task_chars"] == 40


def test_json_mode_keeps_errors_off_stdout(monkeypatch: Any, capsys: Any) -> None:
    def dead(run_id: str) -> Any:  # noqa: ANN401 - raises
        raise debug_run.Unavailable("postgres is not running")

    monkeypatch.setattr(debug_run, "ledger", dead)

    assert debug_run.main(["--run", RUN_ID, "--json"]) == 4
    captured = capsys.readouterr()
    # A pipe must not receive half a document on failure.
    assert captured.out == ""
    assert "postgres is not running" in captured.err


def test_main_exits_one_for_a_run_neither_store_has(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setattr(debug_run, "ledger", lambda run_id: (None, []))
    monkeypatch.setattr(debug_run, "workflow_input", lambda run_id: None)

    assert debug_run.main(["--run", RUN_ID]) == 1
    assert "no run" in capsys.readouterr().err


def test_main_exits_four_when_the_stack_does_not_answer(monkeypatch: Any, capsys: Any) -> None:
    def dead(run_id: str) -> Any:  # noqa: ANN401 - raises
        raise debug_run.Unavailable("postgres is not running")

    monkeypatch.setattr(debug_run, "ledger", dead)

    assert debug_run.main(["--run", RUN_ID]) == 4
    assert "postgres is not running" in capsys.readouterr().err


def test_main_refuses_anything_that_is_not_a_run_id(capsys: Any) -> None:
    assert debug_run.main(["--run", "'; DROP TABLE runs; --"]) == 2
    assert "not a run id" in capsys.readouterr().err


def test_the_makefile_target_guards_and_forwards_the_run_id() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert "debug-run:" in makefile
    recipe = makefile.split("\ndebug-run:", 1)[1].split("\n\n", 1)[0]
    assert 'test -n "$(RUN)"' in recipe
    assert "scripts/debug-run.py --run $(RUN)" in recipe
    # JSON=1 is the only switch: no ARGS passthrough, so the argv stays fixed.
    assert "$(if $(JSON),--json)" in recipe
