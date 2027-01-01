"""A plan is validated data, never authority (ADR-032).

The planner replies with JSON; this module is the only reader. It refuses the
whole reply on the first fault - an unknown field, a pack outside the candidate
set, a forward reference, too many nodes - because a half-accepted plan would
run work nobody approved. The digest is what the ledger records, so a plan can
be named without storing its text.

Stdlib only: the orchestrator imports this inside the Temporal sandbox, and the
sandbox refuses modules that drag in an HTTP client.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from citadel.contracts import MAX_PLAN_NODES

NODE_FIELDS: Final = frozenset({"id", "agent", "task", "depends_on", "when"})
NODE_ID: Final = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")
MAX_TASK_CHARS: Final = 2_000
MAX_WHEN_CHARS: Final = 200
# Two levels: a node and its dependants. Deeper plans are refused rather than
# guessed at, because each level is another model loop and another approval wait.
MAX_DEPTH: Final = 2


class PlanError(ValueError):
    """The reply is not a plan this runtime will execute.

    `code` is the bounded validation reason recorded in `plan.rejected`; the
    message can stay descriptive for the caller and tests.
    """

    def __init__(self, message: str, *, code: str = "plan.invalid") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class PlanNode:
    id: str
    agent: str
    task: str
    depends_on: tuple[str, ...] = ()
    when: str | None = None

    def payload(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "agent": self.agent,
            "task": self.task,
            "depends_on": list(self.depends_on),
            "when": self.when,
        }


@dataclass(frozen=True)
class Plan:
    nodes: tuple[PlanNode, ...]
    digest: str

    def payload(self) -> list[dict[str, Any]]:
        return [node.payload() for node in self.nodes]


def _digest(nodes: tuple[PlanNode, ...]) -> str:
    canonical = json.dumps(
        [node.payload() for node in nodes],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _text(value: Any, *, field: str, limit: int, node_id: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PlanError(f"node {node_id} has no {field}", code=f"plan.node_missing_{field}")
    if len(value) > limit:
        raise PlanError(
            f"node {node_id} {field} is longer than {limit} characters",
            code=f"plan.node_{field}_too_long",
        )
    return value


def _node_id(raw: Mapping[str, Any], index: int) -> str:
    node_id = raw.get("id")
    if not isinstance(node_id, str) or not NODE_ID.match(node_id):
        raise PlanError(
            f"node {index} id {node_id!r} is not a lower-case slug", code="plan.node_id_invalid"
        )
    return node_id


def _entry_id(entry: Any, index: int) -> str:
    if not isinstance(entry, Mapping):
        raise PlanError(f"node {index} is not an object", code="plan.node_not_object")
    return _node_id(entry, index)


def _node_agent(value: Any, *, node_id: str, candidates: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in candidates:
        raise PlanError(
            f"node {node_id} names {value!r}, which is not a candidate",
            code="plan.agent_not_candidate",
        )
    return value


def _node_dependencies(
    value: Any, *, node_id: str, index: int, positions: Mapping[str, int]
) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise PlanError(f"node {node_id} depends_on is not a list", code="plan.depends_on_not_list")
    for dependency in value:
        # Earlier only: a forward reference would need an order the plan does
        # not state, and the runner executes in order.
        if not isinstance(dependency, str):
            raise PlanError(
                f"node {node_id} depends on {dependency!r}, which is not an earlier node",
                code="plan.depends_on_invalid",
            )
        if dependency not in positions:
            raise PlanError(
                f"node {node_id} depends on {dependency!r}, which is not an earlier node",
                code="plan.depends_on_unknown",
            )
        if positions[dependency] >= index:
            raise PlanError(
                f"node {node_id} depends on {dependency!r}, which is not an earlier node",
                code="plan.depends_on_forward",
            )
    if len(set(value)) != len(value):
        raise PlanError(f"node {node_id} repeats a dependency", code="plan.depends_on_repeat")
    return tuple(value)


def _node(
    raw: Any, *, index: int, positions: Mapping[str, int], candidates: frozenset[str]
) -> PlanNode:
    if not isinstance(raw, Mapping):
        raise PlanError(f"node {index} is not an object", code="plan.node_not_object")
    if set(raw) != NODE_FIELDS:
        raise PlanError(
            f"node {index} has fields {sorted(raw)}; expected {sorted(NODE_FIELDS)}",
            code="plan.node_fields",
        )
    node_id = _node_id(raw, index)
    when = raw["when"]
    return PlanNode(
        id=node_id,
        agent=_node_agent(raw["agent"], node_id=node_id, candidates=candidates),
        task=_text(raw["task"], field="task", limit=MAX_TASK_CHARS, node_id=node_id),
        depends_on=_node_dependencies(
            raw["depends_on"], node_id=node_id, index=index, positions=positions
        ),
        when=None
        if when is None
        else _text(when, field="when", limit=MAX_WHEN_CHARS, node_id=node_id),
    )


def _depth(nodes: tuple[PlanNode, ...]) -> int:
    depth: dict[str, int] = {}
    for node in nodes:
        depth[node.id] = 1 + max((depth[parent] for parent in node.depends_on), default=0)
    return max(depth.values(), default=0)


def _entries(raw: Any) -> list[Any]:
    if not isinstance(raw, Mapping) or set(raw) != {"nodes"}:
        raise PlanError(
            "the reply is not an object with only a nodes field", code="plan.reply_shape"
        )
    entries = raw["nodes"]
    if not isinstance(entries, list) or not entries:
        raise PlanError("the plan has no nodes", code="plan.empty")
    if len(entries) > MAX_PLAN_NODES:
        raise PlanError(
            f"the plan has {len(entries)} nodes; the limit is {MAX_PLAN_NODES}",
            code="plan.too_many_nodes",
        )
    return entries


def parse_plan(reply: str, *, candidates: frozenset[str]) -> Plan:
    """The JSON reply as a plan, or PlanError. Nothing is accepted partially."""
    if not candidates:
        raise PlanError("no candidate specialists were supplied", code="plan.no_candidates")
    try:
        raw = json.loads(reply)
    except json.JSONDecodeError as exc:
        raise PlanError(
            "the reply is not JSON; nothing before or after the object is accepted",
            code="plan.not_json",
        ) from exc
    entries = _entries(raw)
    ids = [
        _node_id(entry, index) if isinstance(entry, Mapping) else ""
        for index, entry in enumerate(entries)
    ]
    if len(set(ids)) != len(ids):
        raise PlanError("a node id repeats an earlier node", code="plan.node_id_duplicate")
    positions = {node_id: index for index, node_id in enumerate(ids)}
    nodes = tuple(
        _node(entry, index=index, positions=positions, candidates=candidates)
        for index, entry in enumerate(entries)
    )
    if _depth(nodes) > MAX_DEPTH:
        raise PlanError(f"the plan is deeper than {MAX_DEPTH} levels", code="plan.too_deep")
    return Plan(nodes=nodes, digest=_digest(nodes))
