"""`judge-sample.py` has to survive the path `make calibration-judge` uses.

The script printed `args.out.name`, so a run without `--out` raised AttributeError on its
last line - after the scores file had been written. The artefact landed and the command
exited non-zero, which reads as a failed judge run.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from citadel.evals.rubric import JudgeUnavailable

SCRIPT = Path(__file__).parents[1] / "scripts" / "judge-sample.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("judge_sample_cli", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cli = _load()


class Reading:
    """Scores everything the same; the number is not what this test is about."""

    def score(self, rubric: Any, evidence: str) -> Any:
        return SimpleNamespace(score=3, rationale="read")


def test_the_default_out_path_is_reported_and_exits_zero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out = tmp_path / "judge-scores-v1.json"
    monkeypatch.setattr(cli, "scores_path", lambda version: out)
    monkeypatch.setattr(cli, "_judge", lambda alias, analyzer: Reading())

    assert cli.main(["--alias", "test/alias"]) == 0
    assert out.exists(), "the scores file is still written"
    assert "judge-scores-v1.json" in capsys.readouterr().out, "the resolved path, not args.out"


class Blocked(Reading):
    """Every fixture trips the detector: what a dead presidio looks like from here."""

    def score(self, rubric: Any, evidence: str) -> Any:
        raise JudgeUnavailable("dlp_blocked: detector refused")


class HalfBlocked(Reading):
    """The real sample: the DLP fixtures are unreadable, the rest score."""

    def __init__(self) -> None:
        self.seen = 0

    def score(self, rubric: Any, evidence: str) -> Any:
        self.seen += 1
        if self.seen % 2:
            raise JudgeUnavailable("dlp_blocked: detector refused")
        return super().score(rubric, evidence)


def test_a_partial_run_still_exits_zero_and_names_the_gaps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Twelve of the 120 are blocked by design (#409); the run is still recorded."""
    out = tmp_path / "judge-scores-v1.json"
    monkeypatch.setattr(cli, "scores_path", lambda version: out)
    monkeypatch.setattr(cli, "_judge", lambda alias, analyzer: HalfBlocked())

    assert cli.main(["--alias", "test/alias", "--out", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert any("error" in item for item in payload["items"]), "the gaps are still recorded"
    assert "unreadable; a gap is not a pass" in capsys.readouterr().err


def test_a_run_that_scored_nothing_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """0/120 is the unreachable-detector case, and it must not read as success."""
    out = tmp_path / "judge-scores-v1.json"
    monkeypatch.setattr(cli, "scores_path", lambda version: out)
    monkeypatch.setattr(cli, "_judge", lambda alias, analyzer: Blocked())

    assert cli.main(["--alias", "test/alias", "--out", str(out)]) == 1
    assert "0/120" in capsys.readouterr().out
