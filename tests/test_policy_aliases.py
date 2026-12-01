"""The pinned alias map: only a concrete, confirmable model may be cached."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from citadel.policy.version import PinnedModel, pinned_model


def pin(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, aliases: object) -> None:
    path = tmp_path / "model_aliases.json"
    path.write_text(json.dumps({"version": 1, "aliases": aliases}), encoding="utf-8")
    monkeypatch.setenv("CITADEL_MODEL_ALIASES", str(path))


PINNED = {
    "request": "openrouter/inclusionai/lingsante-3.1-air-vl",
    "reports": "inclusionai/lingsante-3.1-air-vl",
}


def test_a_pinned_alias_names_the_id_sent_and_the_name_reported(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Measured 2026-11-30: a concrete id answers with the upstream's own name."""
    pin(monkeypatch, tmp_path, {"fast": PINNED})

    assert pinned_model("fast") == PinnedModel(
        alias="fast",
        request="openrouter/inclusionai/lingsante-3.1-air-vl",
        reports="inclusionai/lingsante-3.1-air-vl",
    )


def test_the_shipped_map_pins_nothing() -> None:
    """The default `auto/best-fast` is a combo, so v0.3 caches nothing by default."""
    assert pinned_model("auto/best-fast") is None
    assert pinned_model("openrouter/auto") is None
    assert pinned_model("an-unknown-alias") is None
    assert pinned_model("") is None


def test_a_null_target_is_uncacheable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pin(monkeypatch, tmp_path, {"combo": None, "other": PINNED})

    assert pinned_model("combo") is None
    assert pinned_model("other") is not None


def test_a_combo_report_is_refused_as_a_pin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """`auto` is what a combo reports whatever member answered: no provenance."""
    pin(monkeypatch, tmp_path, {"fast": {"request": "x/y", "reports": "auto"}})

    assert pinned_model("fast") is None


@pytest.mark.parametrize(
    "entry",
    [
        "openrouter/inclusionai/lingsante-3.1-air-vl",
        {"request": "x/y"},
        {"request": "", "reports": "y"},
        {"request": "x/y", "reports": "  "},
        {"request": 1, "reports": "y"},
    ],
)
def test_a_malformed_entry_is_uncacheable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, entry: object
) -> None:
    pin(monkeypatch, tmp_path, {"fast": entry})

    assert pinned_model("fast") is None


def test_an_unreadable_map_is_uncacheable_not_an_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CITADEL_MODEL_ALIASES", str(tmp_path / "absent.json"))
    assert pinned_model("fast") is None

    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("CITADEL_MODEL_ALIASES", str(broken))
    assert pinned_model("fast") is None
