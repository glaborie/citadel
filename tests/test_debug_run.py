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

import pytest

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


def test_prose_about_a_bearer_token_is_not_redacted() -> None:
    # Redaction runs over the answer, which is prose: the word alone is not a
    # credential, and mangling it would make the report lie about what was said.
    clean = debug_run.redacted({"answer": "the bearer token rotates hourly"})

    assert clean["answer"] == "the bearer token rotates hourly"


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


def test_summarise_shows_who_chose_the_pack() -> None:
    line = debug_run.summarise(
        "routing.decision",
        {
            "source": "intent",
            "decision": "selected",
            "agent_id": "github",
            "candidates": ["github"],
            "matched_rule_ids": ["github.repository"],
            "table_sha256": "sha256:" + "a" * 64,
        },
    )

    assert "intent/selected" in line
    assert "agent=github" in line
    assert "github.repository" in line


def test_summarise_renders_the_plan_and_its_gate_and_steps() -> None:
    created = debug_run.summarise(
        "plan.created",
        {
            "planner_pack": "planner-1.1.0",
            "plan_digest": "sha256:" + "b" * 64,
            "candidates": ["docker", "github"],
            "nodes": [
                {"id": "diagnose", "agent": "docker", "depends_on": []},
                {"id": "file-issue", "agent": "github", "depends_on": ["diagnose"]},
            ],
        },
    )
    assert "planner-1.1.0" in created
    assert "diagnose:docker" in created and "file-issue:github" in created
    assert "candidates=docker,github" in created

    gate = debug_run.summarise(
        "plan.gate",
        {"node_id": "file-issue", "decision": "skip", "reason": "nothing to file"},
    )
    assert "file-issue skip" in gate and "nothing to file" in gate

    step = debug_run.summarise(
        "plan.step",
        {"node_id": "diagnose", "agent": "docker", "outcome": "completed", "inputs_from": []},
    )
    assert "diagnose docker completed" in step


def test_the_markdown_report_keeps_the_plan_events() -> None:
    events = [
        _event(1, "run.start", {"agent_id": "docker", "prompt_pack_version": "docker-1.0.0"}),
        _event(
            2,
            "plan.created",
            {
                "planner_pack": "planner-1.1.0",
                "candidates": ["docker", "github"],
                "nodes": [{"id": "diagnose", "agent": "docker", "depends_on": []}],
            },
        ),
        _event(
            3,
            "plan.gate",
            {"node_id": "diagnose", "decision": "skip", "reason": "nothing to file"},
        ),
        _event(
            4,
            "plan.step",
            {"node_id": "diagnose", "agent": "docker", "outcome": "skipped", "inputs_from": []},
        ),
        _event(5, "run.end", {"outcome": "completed", "citation_ids": [], "safety_flags": []}),
    ]
    doc = debug_run.document(RUN_ID, {"id": RUN_ID, "status": "completed"}, events, None)

    text = debug_run.report(doc)
    plain = debug_run.render({"id": RUN_ID, "status": "completed"}, events, None)

    for line in (text, plain):
        assert "planner-1.1.0" in line
        assert "diagnose:" in line
        assert "nothing to file" in line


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


def test_json_mode_reports_a_missing_workflow_as_null(monkeypatch: Any, capsys: Any) -> None:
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


def test_report_renders_the_document_as_markdown() -> None:
    events = [
        _event(
            1,
            "run.start",
            {"agent_id": "docker", "prompt_pack_version": "docker-1.1.0", "risk_tier": "T0"},
        ),
        _event(
            2,
            "retrieval.result",
            {
                "status": "answered",
                "source_uris": ["fs:topology/host-inventory.md"],
                "revisions": ["f" * 64],
                "scores": [0.612],
            },
        ),
        _event(
            3,
            "tool.call",
            {"tool": "inspect_containers", "status": "ok", "duration": 84, "args_hash": "ab" * 32},
        ),
        _event(
            4,
            "run.end",
            {
                "outcome": "completed",
                "citation_ids": ["c1"],
                "safety_flags": ["untrusted_external"],
                "answer": "No container is running.",
            },
        ),
    ]
    task = {
        "task": "which container is running checkout-api?",
        "tenant_id": "lab-a",
        "prompt_pack_version": "docker-1.1.0",
        "model_alias": "auto/best-fast",
        "entitlements": ["operator"],
        "run_token": JWT,
    }
    doc = debug_run.document(
        RUN_ID,
        {"id": RUN_ID, "status": "completed", "agent_id": "docker", "risk_tier": "T0"},
        events,
        task,
    )

    text = debug_run.report(doc)

    assert text.startswith(f"# Run `{RUN_ID}`")
    assert "**Asked:** which container is running checkout-api?" in text
    assert "| 2 | `retrieval.result`" in text
    assert "| `fs:topology/host-inventory.md` | `ffffffff` | 0.612 |" in text
    assert "| 3 | `inspect_containers` | ok | 84 |" in text
    assert "1 citation(s)" in text
    assert "flags: `untrusted_external`" in text
    assert "No container is running." in text
    assert JWT not in text


def test_report_keeps_a_pipe_in_the_task_from_ending_the_row() -> None:
    doc = debug_run.document(
        RUN_ID,
        None,
        [_event(1, "run.start", {})],
        {"task": "restart a | b\nand check", "run_token": JWT},
    )

    text = debug_run.report(doc)

    assert "restart a \\| b and check" in text


def test_report_redacts_a_document_it_is_handed_raw() -> None:
    doc = {
        "run_id": RUN_ID,
        "run": None,
        "task": {"task": f"the token is {JWT}"},
        "events": [_event(1, "run.end", {"answer": JWT})],
    }

    text = debug_run.report(doc)

    # The renderer is a boundary: a saved document from elsewhere is not trusted.
    assert JWT not in text
    assert debug_run.REDACTED in text


def test_report_says_where_the_task_went_when_the_workflow_is_gone() -> None:
    doc = debug_run.document(
        RUN_ID,
        None,
        [_event(1, "run.start", {"task_sha256": "ab" * 32, "task_chars": 40})],
        None,
    )

    text = debug_run.report(doc)

    assert "workflow gone" in text
    assert "task_sha256=abababababababab" in text
    assert "task_chars=40" in text


def test_markdown_mode_prints_the_report(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setattr(
        debug_run, "ledger", lambda run_id: ({"id": run_id, "status": "completed"}, [])
    )
    monkeypatch.setattr(debug_run, "workflow_input", lambda run_id: {"task": "which?"})

    assert debug_run.main(["--run", RUN_ID, "--markdown"]) == 0
    assert capsys.readouterr().out.startswith(f"# Run `{RUN_ID}`")


def test_json_and_markdown_together_is_a_usage_error(capsys: Any) -> None:
    with pytest.raises(SystemExit) as raised:
        debug_run.main(["--run", RUN_ID, "--json", "--markdown"])
    assert raised.value.code == 2
    assert "not allowed with" in capsys.readouterr().err


def _done(stdout: str = "", stderr: str = "", returncode: int = 0) -> Any:  # noqa: ANN401
    return debug_run.subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_issue_mode_posts_the_report_through_gh(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setattr(
        debug_run, "ledger", lambda run_id: ({"id": run_id, "status": "completed"}, [])
    )
    monkeypatch.setattr(
        debug_run, "workflow_input", lambda run_id: {"task": "which?", "run_token": JWT}
    )
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake(argv: list[str], **kwargs: Any) -> Any:  # noqa: ANN401 - a CompletedProcess
        calls.append((argv, kwargs))
        return _done("https://github.com/o/r/issues/42#issuecomment-1\n")

    monkeypatch.setattr(debug_run.subprocess, "run", fake)

    assert debug_run.main(["--run", RUN_ID, "--issue", "42"]) == 0
    argv, kwargs = calls[0]
    assert argv == ["gh", "issue", "comment", "42", "--body-file", "-"]
    assert kwargs["input"].startswith(f"# Run `{RUN_ID}`")
    assert JWT not in kwargs["input"]
    assert "issuecomment-1" in capsys.readouterr().out


def test_issue_mode_dry_run_prints_the_body_and_posts_nothing(
    monkeypatch: Any, capsys: Any
) -> None:
    monkeypatch.setattr(
        debug_run, "ledger", lambda run_id: ({"id": run_id, "status": "completed"}, [])
    )
    monkeypatch.setattr(debug_run, "workflow_input", lambda run_id: {"task": "which?"})

    def no_post(issue: int, body: str) -> str:
        raise AssertionError("dry run posted")

    monkeypatch.setattr(debug_run, "post_issue", no_post)

    assert debug_run.main(["--run", RUN_ID, "--issue", "42", "--dry-run"]) == 0
    captured = capsys.readouterr()
    assert "**Asked:** which?" in captured.out
    assert "dry run, would comment on issue 42" in captured.err


def test_issue_mode_reports_a_gh_failure_with_a_hint(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setattr(
        debug_run, "ledger", lambda run_id: ({"id": run_id, "status": "completed"}, [])
    )
    monkeypatch.setattr(debug_run, "workflow_input", lambda run_id: {"task": "which?"})
    monkeypatch.setattr(
        debug_run.subprocess,
        "run",
        lambda *argv, **kwargs: _done(stderr="HTTP 404\n", returncode=1),
    )

    assert debug_run.main(["--run", RUN_ID, "--issue", "42"]) == 4
    err = capsys.readouterr().err
    assert "HTTP 404" in err
    assert "gh auth status" in err


def test_issue_number_must_be_positive(capsys: Any) -> None:
    assert debug_run.main(["--run", RUN_ID, "--issue", "0"]) == 2
    assert "not an issue number" in capsys.readouterr().err


def test_dry_run_without_issue_is_a_usage_error(capsys: Any) -> None:
    assert debug_run.main(["--run", RUN_ID, "--dry-run"]) == 2
    assert "only applies with --issue" in capsys.readouterr().err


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


def test_the_report_target_guards_and_forwards_the_run_id() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipe = makefile.split("\ndebug-report:", 1)[1].split("\n\n", 1)[0]

    assert 'test -n "$(RUN)"' in recipe
    assert "scripts/debug-run.py --run $(RUN) --markdown" in recipe


def test_the_issue_target_guards_and_forwards_both_ids() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipe = makefile.split("\ndebug-issue:", 1)[1].split("\n\n", 1)[0]

    assert 'test -n "$(RUN)"' in recipe
    assert 'test -n "$(ISSUE)"' in recipe
    assert "scripts/debug-run.py --run $(RUN) --issue $(ISSUE)" in recipe
    assert "$(if $(DRY_RUN),--dry-run)" in recipe
