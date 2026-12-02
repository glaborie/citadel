"""Issue #416: `calibration-kappa` has to measure the pairs it just built.

`label-merge.py --version N` writes `labels/` for v1 and `labels-vN/` afterwards, but the
kappa loop hardcoded `labels/`, so a v2 run reported the v1 measurement under the v2 name.
"""

from __future__ import annotations

import re
from pathlib import Path

MAKEFILE = Path(__file__).parents[1] / "Makefile"


def _recipe(target: str) -> str:
    body = MAKEFILE.read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(target)}:.*?(?=^\S|\Z)", body, re.MULTILINE | re.DOTALL)
    assert match is not None, f"no {target} target in the Makefile"
    return match.group(0)


def _rule(name: str) -> str:
    body = MAKEFILE.read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(name)}\s*=.*$", body, re.MULTILINE)
    assert match is not None, f"no {name} variable in the Makefile"
    return match.group(0)


def test_the_kappa_loop_reads_the_versioned_directory() -> None:
    recipe = _recipe("calibration-kappa")

    assert "$(CAL_LABELS)" in recipe, "the directory must not be hardcoded"
    assert "evals/calibration/labels/" not in recipe, "v1's bare directory is CAL_LABELS=v1"


def test_the_directory_rule_matches_label_merge() -> None:
    """`scripts/label-merge.py:29-33`: v1 keeps `labels/`, later versions `labels-vN/`."""
    rule = _rule("CAL_LABELS")

    assert "$(filter 1,$(VERSION))" in rule
    assert "labels-v$(VERSION)" in rule


def test_a_report_only_verdict_is_not_a_target_failure() -> None:
    """Exit 2 is `cohens_kappa.py`'s "may not gate", which is the normal calibration verdict."""
    recipe = _recipe("calibration-kappa")

    assert "test $$? -eq 2" in recipe
