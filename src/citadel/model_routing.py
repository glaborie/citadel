"""Model-tier routing: deterministic intent, embedding, then escalation.

ADR-018 decision 4, which the 2026-12-02 amendment scopes to *model tiers*:
choosing which specialist runs a task is ADR-031 and a separate decision. This
one decides which model answers, and it runs in the worker before the first
model step - an embedding call carries the task to a hosted endpoint, so it has
to follow the DLP gate (ADR-025), and the model is not a run-token claim.

The table lives in `citadel.policy/model_tiers.json` beside `routing.json`: a
reviewed deployment artefact, never pack content. Tiers are ordered cheapest
first and the last one is the safe tier. Every failure - rules that name two
tiers, a weak embedding, an unreadable table, a dead detector or embedder -
returns the safe tier. A run never loses its model, and it never saves money on
text the detector flagged.

The decision is not an authorization control: the caller may still name a model,
and every tool still passes `authorize()`. It is recorded so a cheap-tier miss
on a sensitive request is visible and calibratable.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

# Python 3.12+ target; the python37 compatibility rule does not apply.
# nosemgrep: python.lang.compatibility.python37.python37-compatibility-importlib2
from importlib import resources
from typing import Any, Final, Protocol

from citadel import dlp
from citadel.cache import cosine
from citadel.policy.version import PinnedModel, pinned_model
from citadel.retrieval.errors import RetrievalUnavailable

TABLE_FILE: Final = "model_tiers.json"
ANALYZER_URL_ENV: Final = "CITADEL_DLP_URL"
DEFAULT_ANALYZER_URL: Final = "http://presidio:3000"
# The model a run falls back to when the table cannot be read. It is the same
# deployment default the model step uses, so a table fault changes routing, not
# the run's model.
FALLBACK_MODEL_ENV: Final = "CITADEL_MODEL"
DEFAULT_MODEL: Final = "openrouter/deepseek/deepseek-v4.1-flash-1017"
MIN_THRESHOLD: Final = 0.000001
MAX_REASON: Final = 200

RULE_ID: Final = re.compile(r"^[a-z][a-z0-9.-]{0,31}$")
TIER_NAME: Final = re.compile(r"^[a-z][a-z0-9-]{0,15}$")

# Stage names, as the ledger records them ("a stage-1 match is explainable from
# the ledger event alone").
INTENT: Final = "intent"
EMBEDDING: Final = "embedding"
COMPLEXITY: Final = "complexity"
SENSITIVE: Final = "sensitive"
UNAVAILABLE: Final = "unavailable"

TIER_FIELDS: Final = frozenset({"name", "model", "exemplars"})
RULE_FIELDS: Final = frozenset({"id", "tier", "pattern"})
COMPLEXITY_FIELDS: Final = frozenset({"chars", "pattern"})
TABLE_FIELDS: Final = frozenset(
    {"version", "comment", "safe", "threshold", "margin", "complexity", "tiers", "rules"}
)


class TierError(RuntimeError):
    """The tier table cannot be trusted: a deployment fault, not a bad request."""


class Embedder(Protocol):
    def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


@dataclass(frozen=True)
class Tier:
    name: str
    model: str
    exemplars: tuple[str, ...]


@dataclass(frozen=True)
class TierRule:
    id: str
    tier: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class Complexity:
    chars: int
    pattern: re.Pattern[str] | None

    def matches(self, text: str) -> bool:
        if len(text) >= self.chars:
            return True
        return self.pattern is not None and bool(self.pattern.search(text))


@dataclass(frozen=True)
class TierTable:
    version: int
    safe: str
    threshold: float
    margin: float
    complexity: Complexity | None
    tiers: tuple[Tier, ...]
    rules: tuple[TierRule, ...]
    digest: str

    def tier(self, name: str) -> Tier:
        for tier in self.tiers:
            if tier.name == name:
                return tier
        raise TierError(f"tier table names no tier {name!r}")

    def is_complex(self, text: str) -> bool:
        return self.complexity is not None and self.complexity.matches(text)


@dataclass(frozen=True)
class Seams:
    """What the decision reads from outside itself: detector, embedder and pin."""

    embedder: Embedder | None = None
    opener: Any = None
    resolve: Callable[[str], PinnedModel | None] = pinned_model


@dataclass(frozen=True)
class ModelDecision:
    """One decision, as the ledger, the trace and the run need it."""

    stage: str
    tier: str
    # The name the run carries, so the model step's own pin lookup resolves it.
    alias: str
    # The concrete id the client sends, and the name the endpoint must report.
    model: str
    reports: str
    reason: str
    matched_rule_ids: tuple[str, ...] = ()
    score: float = 0.0
    failure: str = ""
    table_sha256: str = ""


@dataclass(frozen=True)
class _Choice:
    """The tier a stage picked, before the model id is resolved."""

    stage: str
    tier: str
    reason: str
    matched: tuple[str, ...] = ()
    score: float = 0.0
    failure: str = ""


def _text(raw: Any, field_name: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise TierError(f"tier table {field_name} is empty")
    return raw.strip()


def _version(raw: Mapping[str, Any]) -> int:
    version = raw.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise TierError("tier table has no positive integer version")
    return version


def _number(raw: Mapping[str, Any], field_name: str, *, low: float, high: float) -> float:
    candidate = raw.get(field_name)
    if not isinstance(candidate, (int, float)) or isinstance(candidate, bool):
        raise TierError(f"tier table has no numeric {field_name}")
    number = float(candidate)
    if not low <= number <= high:
        raise TierError(f"tier table {field_name} {number} is outside [{low}, {high}]")
    return number


def _tier(raw: Any, seen: set[str]) -> Tier:
    if not isinstance(raw, Mapping):
        raise TierError("tier is not an object")
    if set(raw) != TIER_FIELDS:
        raise TierError(f"tier has fields {sorted(raw)}; expected {sorted(TIER_FIELDS)}")
    name = _text(raw["name"], "tier name")
    if not TIER_NAME.fullmatch(name):
        raise TierError(f"tier name {name!r} is not a lower-case slug")
    if name in seen:
        raise TierError(f"tier table repeats tier {name!r}")
    seen.add(name)
    exemplars = raw["exemplars"]
    if not isinstance(exemplars, list) or not exemplars:
        raise TierError(f"tier {name} has no exemplars for the embedding stage")
    if not all(isinstance(item, str) and item.strip() for item in exemplars):
        raise TierError(f"tier {name} has an empty or non-text exemplar")
    return Tier(
        name=name, model=_text(raw["model"], f"tier {name} model"), exemplars=tuple(exemplars)
    )


def _tiers(raw: Any) -> tuple[Tier, ...]:
    if not isinstance(raw, list) or not raw:
        raise TierError("tier table has no tiers")
    seen: set[str] = set()
    tiers = tuple(_tier(entry, seen) for entry in raw)
    if len(tiers) < 2:
        # One tier is a table that never chooses; that reads as routing while
        # doing nothing, so it is refused rather than silently inert.
        raise TierError("tier table has fewer than two tiers")
    return tiers


def _rule(raw: Any, seen: set[str], tiers: frozenset[str]) -> TierRule:
    if not isinstance(raw, Mapping):
        raise TierError("tier rule is not an object")
    if set(raw) != RULE_FIELDS:
        raise TierError(f"tier rule has fields {sorted(raw)}; expected {sorted(RULE_FIELDS)}")
    rule_id = _text(raw["id"], "rule id")
    if not RULE_ID.fullmatch(rule_id):
        raise TierError(f"tier rule id {rule_id!r} is not a lower-case slug")
    if rule_id in seen:
        raise TierError(f"tier table repeats rule id {rule_id!r}")
    seen.add(rule_id)
    tier = raw["tier"]
    if not isinstance(tier, str) or tier not in tiers:
        raise TierError(f"tier rule {rule_id} names unknown tier {tier!r}")
    pattern = raw["pattern"]
    if not isinstance(pattern, str) or not pattern:
        raise TierError(f"tier rule {rule_id} has no pattern")
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise TierError(f"tier rule {rule_id} has an invalid pattern: {exc}") from exc
    return TierRule(id=rule_id, tier=tier, pattern=compiled)


def _rules(raw: Any, tiers: frozenset[str]) -> tuple[TierRule, ...]:
    if not isinstance(raw, list):
        raise TierError("tier table rules must be a list")
    seen: set[str] = set()
    return tuple(_rule(entry, seen, tiers) for entry in raw)


def _complexity(raw: Any) -> Complexity | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise TierError("tier table complexity is not an object")
    if set(raw) != COMPLEXITY_FIELDS:
        raise TierError(
            f"complexity has fields {sorted(raw)}; expected {sorted(COMPLEXITY_FIELDS)}"
        )
    chars = raw["chars"]
    if not isinstance(chars, int) or isinstance(chars, bool) or chars < 1:
        raise TierError("complexity chars is not a positive integer")
    pattern = raw["pattern"]
    if not isinstance(pattern, str) or not pattern:
        raise TierError("complexity has no pattern")
    try:
        return Complexity(chars=chars, pattern=re.compile(pattern, re.IGNORECASE))
    except re.error as exc:
        raise TierError(f"complexity pattern is invalid: {exc}") from exc


def parse_table(raw: Mapping[str, Any], *, digest: str = "") -> TierTable:
    """Validate one table. Every fault refuses the table, never one tier."""
    if set(raw) - TABLE_FIELDS:
        raise TierError(f"tier table has unknown fields {sorted(set(raw) - TABLE_FIELDS)}")
    tiers = _tiers(raw.get("tiers"))
    names = frozenset(tier.name for tier in tiers)
    safe = _text(raw.get("safe"), "safe tier")
    if safe not in names:
        raise TierError(f"tier table safe tier {safe!r} is not a tier")
    if tiers[-1].name != safe:
        # Ordered cheapest first: a reviewer reads the escalation path off the
        # file, and a safe tier in the middle would make "safer" ambiguous.
        raise TierError(f"safe tier {safe!r} is not the last tier")
    return TierTable(
        version=_version(raw),
        safe=safe,
        threshold=_number(raw, "threshold", low=MIN_THRESHOLD, high=1.0),
        margin=_number(raw, "margin", low=0.0, high=1.0),
        complexity=_complexity(raw.get("complexity")),
        tiers=tiers,
        rules=_rules(raw.get("rules"), names),
        digest=digest,
    )


def load_tiers() -> TierTable:
    """The packaged table, read per call like the model pin: a stale copy is the
    deployment fault this exists to surface."""
    try:
        material = resources.files("citadel.policy").joinpath(TABLE_FILE).read_bytes()
        raw = json.loads(material)
    except (OSError, ValueError) as exc:
        raise TierError(f"tier table unreadable: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise TierError("tier table is not an object")
    return parse_table(raw, digest="sha256:" + hashlib.sha256(material).hexdigest())


def _build(table: TierTable, choice: _Choice, seams: Seams) -> ModelDecision:
    chosen = table.tier(choice.tier or table.safe)
    pin = seams.resolve(chosen.model)
    request_id, reports = (pin.request, pin.reports) if pin is not None else (chosen.model, "")
    return ModelDecision(
        stage=choice.stage,
        tier=chosen.name,
        alias=chosen.model,
        model=request_id,
        reports=reports,
        reason=choice.reason[:MAX_REASON],
        matched_rule_ids=choice.matched,
        score=choice.score,
        failure=choice.failure[:MAX_REASON],
        table_sha256=table.digest,
    )


def _safe(
    stage: str,
    reason: str,
    *,
    matched: tuple[str, ...] = (),
    score: float = 0.0,
    failure: str = "",
) -> _Choice:
    return _Choice(
        stage=stage,
        tier="",  # filled in by the caller, which knows the table's safe tier
        reason=reason,
        matched=matched,
        score=score,
        failure=failure,
    )


def _categories(findings: Sequence[Any]) -> str:
    return ",".join(sorted({str(finding.category) for finding in findings}))


@dataclass(frozen=True)
class _Best:
    tier: str
    score: float
    margin: float


def _similarity(text: str, table: TierTable, embedder: Embedder) -> _Best | None:
    """The best-scoring tier, its score and its lead over the runner-up."""
    texts = [text, *(exemplar for tier in table.tiers for exemplar in tier.exemplars)]
    vectors = embedder.embed(texts)
    if not isinstance(vectors, list) or len(vectors) != len(texts) or not vectors[0]:
        raise RetrievalUnavailable("embedder returned the wrong number of vectors")
    scored: dict[str, float] = {}
    position = 1
    for tier in table.tiers:
        best = max(
            cosine(vectors[0], vectors[position + offset]) for offset in range(len(tier.exemplars))
        )
        scored[tier.name] = best
        position += len(tier.exemplars)
    ordered = sorted(scored.items(), key=lambda item: item[1], reverse=True)
    if not ordered:
        return None
    leader, score = ordered[0]
    runner_up = ordered[1][1] if len(ordered) > 1 else 0.0
    return _Best(tier=leader, score=score, margin=score - runner_up)


def _detect(task: str, seams: Seams) -> tuple[str, _Choice | None]:
    """The text the embedding route may see, and a short-circuit decision.

    The detector's answer decides both: a finding is a safe-tier decision, and
    the text that survives is the form the endpoint may receive.
    """
    url = os.environ.get(ANALYZER_URL_ENV, DEFAULT_ANALYZER_URL)
    try:
        verdict = dlp.inspect(task, surface="record", analyzer_url=url, opener=seams.opener)
    except dlp.DlpUnavailable as exc:
        return "", _safe(
            UNAVAILABLE, "the detector could not classify the request", failure=f"dlp: {exc}"
        )
    if verdict.findings:
        return "", _safe(SENSITIVE, f"dlp:{_categories(verdict.findings)}")
    return verdict.text, None


def _by_rules(text: str, table: TierTable) -> _Choice | None:
    """Stage 1: exactly one tier named by the reviewed rules, else no decision."""
    matched = tuple(rule for rule in table.rules if rule.pattern.search(text))
    ids = tuple(rule.id for rule in matched)
    tiers = {rule.tier for rule in matched}
    if len(tiers) > 1:
        return _safe(COMPLEXITY, "the intent rules name more than one tier", matched=ids)
    if not tiers:
        return None
    tier = next(iter(tiers))
    if tier != table.safe and table.is_complex(text):
        return _safe(COMPLEXITY, "complex", matched=ids)
    return _Choice(INTENT, tier, "rule " + ",".join(ids), matched=ids)


def _by_embedding(text: str, table: TierTable, embedder: Embedder) -> _Choice | None:
    """Stage 2: the leading tier only when it clears both the threshold and its lead."""
    best = _similarity(text, table, embedder)
    if best is None:
        return None
    if best.score < table.threshold or best.margin < table.margin:
        reason = "ambiguous" if best.score < table.threshold else "close call"
        return _safe(COMPLEXITY, reason, score=best.score)
    if best.tier != table.safe and table.is_complex(text):
        return _safe(COMPLEXITY, "complex", score=best.score)
    return _Choice(
        EMBEDDING,
        best.tier,
        f"score={best.score:.3f} margin={best.margin:.3f}",
        score=best.score,
    )


def _route(text: str, table: TierTable, seams: Seams) -> _Choice:
    """Stages 1-3, in order, once the detector has cleared the text."""
    choice = _by_rules(text, table)
    if choice is not None:
        return choice
    if seams.embedder is not None:
        try:
            choice = _by_embedding(text, table, seams.embedder)
        except RetrievalUnavailable as exc:
            return _safe(
                UNAVAILABLE, "the embedding route could not answer", failure=f"embedding: {exc}"
            )
    return choice or _safe(COMPLEXITY, "ambiguous")


def _no_table(failure: str, seams: Seams) -> ModelDecision:
    """An unreadable table is a decision, not a lost model: use the default."""
    model = os.environ.get(FALLBACK_MODEL_ENV, "").strip() or DEFAULT_MODEL
    pin = seams.resolve(model)
    request_id, reports = (pin.request, pin.reports) if pin is not None else (model, "")
    reason = (failure or "tier table unavailable")[:MAX_REASON]
    return ModelDecision(
        stage=UNAVAILABLE,
        tier="",
        alias=model,
        model=request_id,
        reports=reports,
        reason=reason,
        failure=reason,
    )


def choose_model(
    task: str,
    *,
    table: TierTable | None,
    failure: str = "",
    seams: Seams | None = None,
) -> ModelDecision:
    """The tier for one request: a decision, never an exception."""
    seams = seams or Seams()
    if table is None:
        return _no_table(failure, seams)
    text, choice = _detect(task, seams)
    return _build(table, choice or _route(text, table, seams), seams)
