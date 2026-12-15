"""Deterministic specialist selection: a reviewed table, no model call.

ADR-031 put selection in the API, before the run token is minted, because `agent`
is a token claim and only the API signs. ADR-032 widened the result: a request can
name two specialists ("diagnose checkout-api, then log an issue"), so the router
returns a candidate set and a primary instead of a single agent or a refusal.

This module is the whole decision. It reads nothing but the task and the table:
no network, no model, no ledger. The caller records the result; the table lives in
`policy/`, never in a skill pack, because a pack that could add its own triggers
would widen its own eligibility (ADR-011).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass

# Python 3.12+ target; the python37 compatibility rule does not apply.
# nosemgrep: python.lang.compatibility.python37.python37-compatibility-importlib2
from importlib import resources
from typing import Any, Final

from citadel.skills import pack_names

TABLE_FILE: Final = "routing.json"
RULE_ID: Final = re.compile(r"^[a-z][a-z0-9.-]{0,31}$")
KINDS: Final = ("action", "topic")
# The pack that answers when nothing matched. Tool-less by design (#343).
FALLBACK_AGENT: Final = "docs"
# Not a specialist: it plans, and a rule that selected it would be a wiring bug.
NOT_ROUTABLE: Final = frozenset({"planner"})
SELECTED: Final = "selected"
PLANNED: Final = "planned"
FALLBACK: Final = "fallback"

RULE_FIELDS: Final = frozenset({"id", "agent", "kind", "pattern"})


class RoutingError(RuntimeError):
    """The routing table cannot be trusted: a deployment fault, not a bad request."""


@dataclass(frozen=True)
class Rule:
    id: str
    agent: str
    kind: str  # action | topic
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class RoutingTable:
    version: int
    fallback: str
    rules: tuple[Rule, ...]
    digest: str


@dataclass(frozen=True)
class Route:
    """One decision, as the ledger and the orchestrator need it."""

    candidates: tuple[str, ...]
    primary: str
    matched_rule_ids: tuple[str, ...]
    decision: str


def _digest(material: bytes) -> str:
    return "sha256:" + hashlib.sha256(material).hexdigest()


def _rule(raw: Mapping[str, Any], *, installed_packs: frozenset[str]) -> Rule:
    if set(raw) != RULE_FIELDS:
        raise RoutingError(f"routing rule has fields {sorted(raw)}; expected {sorted(RULE_FIELDS)}")
    rule_id = _rule_id(raw["id"])
    agent = _rule_agent(raw["agent"], installed_packs=installed_packs, rule_id=rule_id)
    return Rule(
        id=rule_id,
        agent=agent,
        kind=_rule_kind(raw["kind"], rule_id),
        pattern=_rule_pattern(raw["pattern"], rule_id),
    )


def _rule_id(value: Any) -> str:
    if not isinstance(value, str) or not RULE_ID.match(value):
        raise RoutingError(f"routing rule id {value!r} is not a lower-case slug")
    return value


def _rule_agent(value: Any, *, installed_packs: frozenset[str], rule_id: str) -> str:
    if not isinstance(value, str) or not value:
        raise RoutingError(f"routing rule {rule_id} names no agent")
    if value in NOT_ROUTABLE:
        raise RoutingError(f"routing rule {rule_id} names {value}, which is not a specialist")
    if value not in installed_packs:
        raise RoutingError(f"routing rule {rule_id} names agent {value!r}, which has no pack")
    return value


def _rule_kind(value: Any, rule_id: str) -> str:
    if value not in KINDS:
        raise RoutingError(f"routing rule {rule_id} has kind {value!r}; expected action or topic")
    return str(value)


def _rule_pattern(value: Any, rule_id: str) -> re.Pattern[str]:
    if not isinstance(value, str) or not value:
        raise RoutingError(f"routing rule {rule_id} has no pattern")
    try:
        return re.compile(value, re.IGNORECASE)
    except re.error as exc:
        raise RoutingError(f"routing rule {rule_id} has an invalid pattern: {exc}") from exc


def _version(raw: Mapping[str, Any]) -> int:
    version = raw.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise RoutingError("routing table has no positive integer version")
    return version


def _fallback(raw: Mapping[str, Any], *, installed_packs: frozenset[str]) -> str:
    fallback = raw.get("fallback", FALLBACK_AGENT)
    if not isinstance(fallback, str) or not fallback:
        raise RoutingError("routing table names no fallback agent")
    if fallback in NOT_ROUTABLE:
        raise RoutingError(f"routing fallback is {fallback}, which is not a specialist")
    if fallback not in installed_packs:
        raise RoutingError(f"routing fallback {fallback!r} has no pack")
    return fallback


def _rule_entry(entry: Any, seen: set[str], installed_packs: frozenset[str]) -> Rule:
    if not isinstance(entry, Mapping):
        raise RoutingError("routing rule is not an object")
    rule = _rule(entry, installed_packs=installed_packs)
    if rule.id in seen:
        raise RoutingError(f"routing table repeats rule id {rule.id!r}")
    seen.add(rule.id)
    return rule


def _rules(entries: Any, *, installed_packs: frozenset[str]) -> tuple[Rule, ...]:
    if not isinstance(entries, list) or not entries:
        raise RoutingError("routing table has no rules")
    seen: set[str] = set()
    return tuple(_rule_entry(entry, seen, installed_packs) for entry in entries)


def parse_table(
    raw: Mapping[str, Any],
    *,
    installed_packs: frozenset[str],
    digest: str = "",
) -> RoutingTable:
    """Validate one table. Every fault refuses the table, never one rule.

    A half-valid table would route some requests and silently fall back on others,
    which reads as a model failure instead of the deployment fault it is.
    """
    return RoutingTable(
        version=_version(raw),
        fallback=_fallback(raw, installed_packs=installed_packs),
        rules=_rules(raw.get("rules"), installed_packs=installed_packs),
        digest=digest,
    )


def load_table(*, installed_packs: frozenset[str] | None = None) -> RoutingTable:
    """The packaged table, validated against the packs this deployment has."""
    try:
        material = resources.files("citadel.policy").joinpath(TABLE_FILE).read_bytes()
        raw = json.loads(material)
    except (OSError, ValueError) as exc:
        raise RoutingError(f"routing table unreadable: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise RoutingError("routing table is not an object")
    installed = pack_names() if installed_packs is None else installed_packs
    return parse_table(raw, installed_packs=installed, digest=_digest(material))


def _candidates(matched: list[Rule]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(rule.agent for rule in matched))


def _primary(matched: list[Rule], candidates: tuple[str, ...]) -> str:
    actions = {rule.agent for rule in matched if rule.kind == "action"}
    return actions.pop() if len(actions) == 1 else candidates[0]


def route(task: str, table: RoutingTable) -> Route:
    """Every agent whose rule matched, the primary intent, and why.

    Candidates are deduplicated in table order, so the same task and the same
    table always produce the same tuple. The primary is the agent with the only
    action match - the thing the request asks to be done - and otherwise the
    first candidate, which keeps a topical request anchored on the pack its first
    rule names. With no match the tool-less fallback answers.
    """
    matched: list[Rule] = [rule for rule in table.rules if rule.pattern.search(task)]
    if not matched:
        return Route(
            candidates=(table.fallback,),
            primary=table.fallback,
            matched_rule_ids=(),
            decision=FALLBACK,
        )
    candidates = _candidates(matched)
    return Route(
        candidates=candidates,
        primary=_primary(matched, candidates),
        matched_rule_ids=tuple(rule.id for rule in matched),
        decision=SELECTED if len(candidates) == 1 else PLANNED,
    )
