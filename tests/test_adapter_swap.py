"""Replacing both protocol adapters is replacing two objects (#473).

The v0.4 exit criterion is that swapping the MCP `ToolSource` and the A2A
`AgentConnector` needs no worker, policy or skill-pack change. This module wires
both seams into one request-shaped path: assemble the offers, authorise the
catalog tool through the real chokepoint, invoke it, then delegate the follow-up
question. The adapters are the only thing that differs between the two runs.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from citadel import agents
from citadel.identity.run_token import RunContext
from citadel.policy import AuthorizationRequest, load_catalog
from citadel.policy.authorize import authorize
from citadel.tools import ToolOffer, assemble

ROOT = Path(__file__).resolve().parent.parent
CONTEXT = RunContext(
    run_id="run-1",
    tenant_id="lab-a",
    user_id="user-alice",
    agent_id="docker",
    scopes=frozenset({"operator"}),
    risk_tier="T1",
)
ENQUIRY = agents.Enquiry(
    run_id="run-1", tenant_id="lab-a", agent_id="docker", question="is the stack healthy?"
)
OBSERVATION = {"stdout": "checkout-api running", "exit_code": 0}
ANSWER = "checkout-api is running."


class _Checker:
    def can_call(self, *, user: str, obj: str) -> bool:
        return True

    def can_approve(self, *, agent: str, obj: str) -> bool:
        return True

    def readable_documents(self, *, user: str) -> list[str]:
        return []


class _RunStore:
    def exists(self, *, tenant_id: str, run_id: str) -> bool:
        return True


class _Ledger:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def append(self, **row: Any) -> int:
        self.rows.append(row)
        return len(self.rows)


class _Source:
    """A tool source with no protocol at all: discovery plus one invocation."""

    def __init__(self, namespace: str) -> None:
        self.name = namespace
        self.invocations: list[Mapping[str, Any]] = []

    def discover(self) -> tuple[ToolOffer, ...]:
        return (
            ToolOffer(
                name=f"{self.name}/read_logs",
                tool="read_logs",
                digest=hashlib.sha256(self.name.encode()).hexdigest(),
            ),
        )

    def invoke(self, offer: ToolOffer, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        assert offer.tool == "read_logs"
        self.invocations.append(arguments)
        return dict(OBSERVATION)


class _Connector:
    """A connector whose answer and provenance are the only adapter-specific data."""

    def __init__(self, name: str) -> None:
        self.name = name

    def enquire(self, enquiry: agents.Enquiry) -> agents.AgentResult:
        return agents.AgentResult(
            answer=agents.answer(ANSWER),
            provenance=agents.Provenance(
                connector=self.name, agent=self.name, correlation_id=enquiry.run_id
            ),
            claims=agents.Claims(tenant_id=enquiry.tenant_id),
        )


@dataclass(frozen=True)
class Wiring:
    source: _Source
    connector: _Connector


@dataclass(frozen=True)
class Receipt:
    offer: str
    tool: str
    decision: tuple[str, str]
    observation: Mapping[str, Any]
    answer: str
    events: tuple[str, ...]


def run_request(wiring: Wiring) -> Receipt:
    """One request through both seams and the real policy chokepoint."""
    offers = assemble([wiring.source])
    offer = next(iter(offers.values()))
    decision = authorize(
        AuthorizationRequest(
            user_id=CONTEXT.user_id,
            tenant_id=CONTEXT.tenant_id,
            run_id=CONTEXT.run_id,
            agent_id=CONTEXT.agent_id,
            tool=offer.tool,
        ),
        _Checker(),
        _RunStore(),
        catalog=load_catalog(),
    )
    assert decision.outcome == "allow", decision
    observation = wiring.source.invoke(offer, {"service": "checkout-api"})
    ledger = _Ledger()
    result = agents.delegate(wiring.connector, ENQUIRY, context=CONTEXT, audit=ledger)
    return Receipt(
        offer=offer.name,
        tool=offer.tool,
        decision=(decision.outcome, decision.rule_id),
        observation=observation,
        answer=result.answer.text,
        events=tuple(str(row["event_type"]) for row in ledger.rows),
    )


def tree_digest(*roots: Path) -> str:
    digest = hashlib.sha256()
    for root in roots:
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            digest.update(path.relative_to(ROOT).as_posix().encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()


def test_swapping_both_adapters_runs_the_same_request_unchanged() -> None:
    first = Wiring(_Source("mcp-a"), _Connector("a2a-a"))
    second = Wiring(_Source("plain-b"), _Connector("local"))

    before = run_request(first)
    after = run_request(second)

    assert before.offer == "mcp-a/read_logs" and after.offer == "plain-b/read_logs"
    assert before.tool == after.tool == "read_logs"
    assert before.decision == after.decision == ("allow", "policy.allowed")
    assert before.observation == after.observation == OBSERVATION
    assert before.answer == after.answer == ANSWER
    assert before.events == after.events == (agents.ACCEPTED,)


def test_the_swap_touches_no_worker_policy_or_pack_file() -> None:
    watched = (
        ROOT / "src" / "citadel" / "workflows",
        ROOT / "src" / "citadel" / "policy",
        ROOT / "skills",
    )
    policy = {name: spec.tier for name, spec in load_catalog().items()}
    before = tree_digest(*watched)

    run_request(Wiring(_Source("mcp-a"), _Connector("a2a-a")))
    run_request(Wiring(_Source("plain-b"), _Connector("local")))

    assert tree_digest(*watched) == before
    assert {name: spec.tier for name, spec in load_catalog().items()} == policy
