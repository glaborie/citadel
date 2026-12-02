"""Model-tier routing: three stages, and every failure lands on the safe tier.

The shipped table is exercised as a repository artefact: its digest is pinned so
an edit that is not deliberate fails. The decisions that matter here are the
ones ADR-018 decision 4 names - a sensitive request never takes the cheap tier,
an ambiguous one escalates, and a stage-1 match is explainable from the record.
"""

from __future__ import annotations

import json
import pathlib
from typing import Any

import pytest

from citadel.model_routing import (
    COMPLEXITY,
    DEFAULT_MODEL,
    EMBEDDING,
    INTENT,
    SENSITIVE,
    UNAVAILABLE,
    ModelDecision,
    Seams,
    TierError,
    load_tiers,
    parse_table,
)
from citadel.model_routing import choose_model as choose
from citadel.retrieval.errors import RetrievalUnavailable

TIERS = [
    {"name": "fast", "model": "fast-model", "exemplars": ["summarise this page"]},
    {"name": "strong", "model": "strong-model", "exemplars": ["diagnose this outage"]},
]
# Pinned because a silent table edit is exactly what this file exists to catch.
SHIPPED_DIGEST = "sha256:7eced6db2f31e07598c5906659ff8a3d686f603a99e8680be7dd1b97d46e48d1"


def rule(rule_id: str, tier: str, pattern: str) -> dict[str, Any]:
    return {"id": rule_id, "tier": tier, "pattern": pattern}


def table(**overrides: Any) -> Any:
    digest = overrides.pop("digest", "sha256:test")
    raw: dict[str, Any] = {
        "version": 1,
        "safe": "strong",
        "threshold": 0.9,
        "margin": 0.05,
        "tiers": TIERS,
        "rules": [],
    }
    raw.update(overrides)
    return parse_table(raw, digest=digest)


def unpinned(_: str) -> None:
    return None


class Detector:
    """Stub Presidio: an answer keyed by the text it is asked about."""

    def __init__(self, findings: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.findings = findings or {}

    def __call__(self, request: Any, timeout: Any = None) -> Detector:
        payload = json.loads(request.data)
        self._body = json.dumps(self.findings.get(payload["text"], [])).encode()
        return self

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> Detector:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class Embedder:
    def __init__(self, vectors: list[list[float]]) -> None:
        self.vectors = vectors
        self.texts: list[str] = []

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.texts = list(texts)
        return self.vectors


def dead(*_: Any, **__: Any) -> Any:
    import urllib.error

    raise urllib.error.URLError("connection refused")


def decide(task: str, **kwargs: Any) -> ModelDecision:
    seams = Seams(
        embedder=kwargs.pop("embedder", None),
        opener=kwargs.pop("opener", Detector()),
        resolve=unpinned,
    )
    return choose(task, table=kwargs.pop("table", table()), seams=seams, **kwargs)


def test_stage_one_matches_a_reviewed_rule_and_says_which() -> None:
    decision = decide(
        "summarise the incident report",
        table=table(rules=[rule("fast.summary", "fast", r"\bsummarise\b")]),
    )
    assert decision.stage == INTENT
    assert decision.tier == "fast"
    assert decision.model == "fast-model"
    assert decision.matched_rule_ids == ("fast.summary",)
    assert decision.table_sha256, "a stage-1 match must be explainable from the record"
    assert "fast.summary" in decision.reason


def test_rules_that_name_two_tiers_escalate() -> None:
    decision = decide(
        "summarise the outage",
        table=table(
            rules=[
                rule("fast.summary", "fast", r"\bsummarise\b"),
                rule("strong.outage", "strong", r"\boutage\b"),
            ]
        ),
    )
    assert decision.stage == COMPLEXITY
    assert decision.tier == "strong"
    assert decision.matched_rule_ids == ("fast.summary", "strong.outage")


def test_the_embedding_stage_picks_the_closest_tier() -> None:
    embedder = Embedder([[1.0, 0.0], [1.0, 0.0], [0.0, 1.0]])
    decision = decide("trim this text", embedder=embedder)
    assert decision.stage == EMBEDDING
    assert decision.tier == "fast"
    assert decision.score == 1.0
    assert len(embedder.texts) == 3, "the task and both exemplars are embedded once"


def test_a_weak_embedding_escalates() -> None:
    decision = decide("who knows", embedder=Embedder([[1.0, 0.0], [0.0, 1.0], [0.0, 1.0]]))
    assert decision.stage == COMPLEXITY
    assert decision.tier == "strong"
    assert decision.reason == "ambiguous"


def test_a_close_embedding_call_escalates() -> None:
    decision = decide("who knows", embedder=Embedder([[1.0, 0.0], [1.0, 0.0], [1.0, 0.0]]))
    assert decision.stage == COMPLEXITY
    assert decision.tier == "strong"
    assert decision.reason == "close call"


def test_a_complex_task_escalates_even_when_a_fast_rule_matches() -> None:
    decision = decide(
        "summarise " + "x" * 700,
        table=table(
            rules=[rule("fast.summary", "fast", r"\bsummarise\b")],
            complexity={"chars": 600, "pattern": r"\bthen\b"},
        ),
    )
    assert decision.stage == COMPLEXITY
    assert decision.tier == "strong"
    assert decision.reason == "complex"


def test_a_sensitive_request_never_takes_the_cheap_tier() -> None:
    text = "summarise the report for alice@example.com"
    start = text.index("alice@example.com")
    detector = Detector(
        {
            text: [
                {
                    "entity_type": "EMAIL_ADDRESS",
                    "start": start,
                    "end": start + len("alice@example.com"),
                    "score": 0.9,
                }
            ]
        }
    )
    decision = decide(
        text,
        table=table(rules=[rule("fast.summary", "fast", r"\bsummarise\b")]),
        opener=detector,
    )
    assert decision.stage == SENSITIVE
    assert decision.tier == "strong"
    assert "EMAIL_ADDRESS" in decision.reason


def test_a_dead_detector_escalates_and_records_the_failure() -> None:
    decision = decide(
        "summarise the report",
        table=table(rules=[rule("fast.summary", "fast", r"\bsummarise\b")]),
        opener=dead,
    )
    assert decision.stage == UNAVAILABLE
    assert decision.tier == "strong"
    assert decision.failure.startswith("dlp:")


def test_an_embedding_failure_escalates_and_records_the_failure() -> None:
    class Broken:
        def embed(self, texts: list[str]) -> list[list[float]]:
            raise RetrievalUnavailable("endpoint refused")

    decision = decide("trim this text", embedder=Broken())
    assert decision.stage == UNAVAILABLE
    assert decision.tier == "strong"
    assert decision.failure.startswith("embedding:")


def test_an_unreadable_table_keeps_the_run_on_the_default_model() -> None:
    decision = choose(
        "summarise this",
        table=None,
        failure="table: unreadable",
        seams=Seams(resolve=unpinned),
    )
    assert decision.stage == UNAVAILABLE
    assert decision.model == DEFAULT_MODEL
    assert decision.failure == "table: unreadable"


def test_the_chosen_alias_resolves_to_its_concrete_model(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    path = tmp_path / "model_aliases.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "aliases": {"fast-model": {"request": "openrouter/fast-id", "reports": "fast-id"}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CITADEL_MODEL_ALIASES", str(path))
    decision = choose(
        "summarise this",
        table=table(rules=[rule("fast.summary", "fast", r"\bsummarise\b")]),
        seams=Seams(opener=Detector()),
    )
    assert decision.alias == "fast-model", "the run carries the name the pin is keyed on"
    assert decision.model == "openrouter/fast-id", "the client sends the concrete id"
    assert decision.reports == "fast-id", "the endpoint must report the concrete name"
    from citadel.policy.version import pinned_model

    pin = pinned_model(decision.alias)
    assert pin is not None and pin.reports == decision.reports, (
        "the run carries the alias; the cache partition keys on the concrete name it resolves to"
    )


def test_the_shipped_table_is_valid_and_its_digest_is_pinned() -> None:
    shipped = load_tiers()
    assert shipped.digest == SHIPPED_DIGEST
    assert shipped.safe == shipped.tiers[-1].name
    assert all(rule_.tier in {tier.name for tier in shipped.tiers} for rule_ in shipped.rules)


def test_the_fallback_matches_the_model_steps_default() -> None:
    from citadel.workflows.model_step import DEFAULT_ALIAS

    assert DEFAULT_MODEL == DEFAULT_ALIAS


def _raw(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "version": 1,
        "safe": "strong",
        "threshold": 0.9,
        "margin": 0.05,
        "tiers": TIERS,
        "rules": [],
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (_raw(version=None), "version"),
        (_raw(safe="nobody"), "safe tier"),
        (_raw(safe="fast"), "not the last"),
        (_raw(tiers=TIERS[:1]), "fewer than two"),
        (_raw(weight=1), "unknown fields"),
        (_raw(rules=[rule("x.y", "other", "x")]), "unknown tier"),
        (_raw(rules=[rule("x.y", "fast", "(")]), "invalid pattern"),
        (_raw(rules=[rule("A.b", "fast", "x")]), "lower-case slug"),
        (
            _raw(
                tiers=[
                    {"name": "fast", "model": "m", "exemplars": []},
                    {"name": "strong", "model": "m", "exemplars": ["x"]},
                ]
            ),
            "no exemplars",
        ),
        (_raw(threshold=2.0), "outside"),
    ],
)
def test_a_malformed_table_is_refused(raw: dict[str, Any], message: str) -> None:
    with pytest.raises(TierError, match=message):
        parse_table(raw)
