"""The README count gate has to fail, not just print, when it is out of date.

#280 and #420 each merged a README whose measured numbers had drifted. The gate
parses the sentences, so its two failure modes are pinned here: a stale number
and a reworded sentence must both exit 1.
"""

from __future__ import annotations

import sys
from importlib import util
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check-readme-counts.py"


@pytest.fixture(name="gate")
def gate_fixture() -> ModuleType:
    spec = util.spec_from_file_location("check_readme_counts", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = util.module_from_spec(spec)
    # dataclasses resolves the module through sys.modules while it executes.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def compose_text() -> str:
    """30 definitions: 4 one-shots and 26 long-running, 23 of them health-checked."""
    lines = ["services:"]
    for index in range(30):
        lines.append(f"  svc-{index:02d}:")
        if index < 4:
            lines.append("    restart: no")
        else:
            lines.append("    restart: unless-stopped")
            if index - 4 < 23:
                lines.append("    healthcheck:")
                lines.append("      test: [CMD, true]")
    return "\n".join(lines) + "\n"


def readme_text(
    *,
    definitions: int = 30,
    long_running: int = 26,
    healthchecks: int = 23,
    collected: int = 1389,
    passed: int = 1336,
    skipped: int = 53,
    make_up: str | None = None,
) -> str:
    sentence = make_up or f"starts the {definitions} Compose definitions without a profile"
    return (
        "# Citadel\n\n"
        f"`make up` {sentence}.\n\n"
        f"{long_running} services are long-running, {healthchecks} declare health checks "
        f"and all {healthchecks} are healthy.\n\n"
        f"`make test` collects {collected} tests: {passed} pass and {skipped} skip.\n\n"
        f"Verification status: {long_running} long-running services, {healthchecks} with "
        f"health checks and all {healthchecks} healthy.\n"
    )


def run_gate(
    gate: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    readme: str,
) -> int:
    (tmp_path / "compose.yaml").write_text(compose_text(), encoding="utf-8")
    (tmp_path / "README.md").write_text(readme, encoding="utf-8")
    monkeypatch.setattr(gate, "ROOT", tmp_path)
    monkeypatch.setattr(gate, "collected_tests", lambda: 1389)
    monkeypatch.setattr(sys, "argv", ["check-readme-counts.py"])
    return int(gate.main())


def test_stale_numbers_fail(
    gate: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    readme = readme_text(definitions=31, long_running=25, healthchecks=22, collected=1400)

    assert run_gate(gate, monkeypatch, tmp_path, readme) == 1

    errors = capsys.readouterr().err
    assert "README says [31], measured [30]" in errors
    assert "README says [25, 22, 22], measured [26, 23, 23]" in errors
    assert "README says 1400, measured 1389" in errors


def test_reworded_sentence_fails(
    gate: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    readme = readme_text(make_up="starts the 30 Compose services without a profile")

    assert run_gate(gate, monkeypatch, tmp_path, readme) == 1

    errors = capsys.readouterr().err
    assert "What runs today: make up: the sentence the gate reads is missing or reworded" in errors


def test_matching_numbers_pass(
    gate: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_gate(gate, monkeypatch, tmp_path, readme_text()) == 0
    assert "README counts match" in capsys.readouterr().out
