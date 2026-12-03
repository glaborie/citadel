# smellcheck: disable-file SC505 -- the audit ledger's append is the one write
# API and is called from every component by design (ADR-015).
"""External agents behind an adapter seam, never behind policy (ADR-021).

An `AgentConnector` delegates an enquiry and returns text plus where it came from.
The result is data: it is not an identity, a grant or a policy decision. A result
that claims a wider tenant, tool set, scope set or tier than the verified run is
refused, audited and raised to the caller, so a run that asked for it fails closed
instead of continuing on a claim a remote agent made up.

Nothing here calls policy, loads a worker definition or a skill pack, or imports
a protocol SDK. Swapping the adapter is replacing one object: workers, policy
and skill packs do not change (ADR-021 decisions 3 and 4).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final, Protocol

from citadel.hashing import arguments_hash
from citadel.identity.run_token import RunContext
from citadel.tools.bounds import DEFAULT_EVENT_LIMIT, Bounded, bound

ACCEPTED: Final = "agent.connector"
REFUSED: Final = "agent.connector_refused"
TIER_RANK: Final = {"T0": 0, "T1": 1, "T2": 2}
# Provenance is metadata, not prose: a longer value is a shape nobody reviewed.
MAX_FIELD: Final = 256


class ConnectorRefused(RuntimeError):  # noqa: SC306 - the rule id is the value
    """A connector result claimed more than the verified run holds."""

    def __init__(self, rule_id: str) -> None:
        self.rule_id = rule_id
        super().__init__(rule_id)


class Ledger(Protocol):
    """The slice of `AuditLedger` this module needs."""

    def append(  # noqa: SC606 - an eight-line protocol is not worth a shared module
        self,
        *,
        tenant_id: str,
        event_type: str,
        actor_type: str,
        actor_id: str,
        payload: dict[str, Any],
    ) -> Any: ...


@dataclass(frozen=True)
class Enquiry:
    run_id: str
    tenant_id: str
    agent_id: str
    question: str


@dataclass(frozen=True)
class Provenance:
    connector: str
    agent: str
    correlation_id: str


@dataclass(frozen=True)
class Claims:
    """What the remote side says it is. Compared, never applied."""

    tenant_id: str
    tools: tuple[str, ...] = ()
    scopes: frozenset[str] = frozenset()
    tier: str = "T0"


@dataclass(frozen=True)
class AgentResult:
    answer: Bounded
    provenance: Provenance
    claims: Claims


class AgentConnector(Protocol):
    name: str

    def enquire(self, enquiry: Enquiry) -> AgentResult: ...


def answer(text: str) -> Bounded:
    """Bound a reply at the event-history cap, like any other observation."""
    return bound(text, limit=DEFAULT_EVENT_LIMIT)


def local_connector() -> AgentConnector:
    """The adapter a deployment runs when no external agent is configured."""
    return LocalConnector()


class LocalConnector:  # noqa: SC306 - a stateless adapter is the whole point
    """Answer explicitly instead of pretending a remote agent spoke.

    It claims nothing beyond the tenant it was asked about, so the seam is
    exercised end to end without a network or a protocol SDK.
    """

    name = "local"

    def enquire(self, enquiry: Enquiry) -> AgentResult:
        return AgentResult(
            answer=answer("no external agent is configured; the enquiry was not delegated"),
            provenance=Provenance(
                connector=self.name, agent=self.name, correlation_id=enquiry.run_id
            ),
            claims=Claims(tenant_id=enquiry.tenant_id),
        )


def delegate(
    connector: AgentConnector,
    enquiry: Enquiry,
    *,
    context: RunContext,
    audit: Ledger,
) -> AgentResult:
    """Ask through the seam, then accept nothing wider than the verified run.

    An exception is the fail-closed path: a refused result is never returned to a
    caller that might feed it back to a model.
    """
    if (enquiry.run_id, enquiry.tenant_id, enquiry.agent_id) != (
        context.run_id,
        context.tenant_id,
        context.agent_id,
    ):
        _record(audit, context, REFUSED, {"rule_id": "agent.enquiry_mismatch"})
        raise ConnectorRefused("agent.enquiry_mismatch")
    return accept(connector.enquire(enquiry), context=context, audit=audit)


def accept(result: AgentResult, *, context: RunContext, audit: Ledger) -> AgentResult:
    rule_id = _wider(result, context)
    if rule_id is not None:
        payload = {"rule_id": rule_id, **_evidence(result)}
        _record(audit, context, REFUSED, payload)
        raise ConnectorRefused(rule_id)
    _record(audit, context, ACCEPTED, _evidence(result))
    return result


def _wider(result: AgentResult, context: RunContext) -> str | None:
    return _shape_error(result) or _claims_error(result.claims, context)


def _shape_error(result: AgentResult) -> str | None:
    if not isinstance(result, AgentResult):
        return "agent.result_untyped"
    answer = result.answer
    if not isinstance(answer, Bounded):
        return "agent.answer_untyped"
    text = answer.text
    if len(text.encode("utf-8")) > DEFAULT_EVENT_LIMIT:
        return "agent.answer_unbounded"
    if not _provenance_ok(result.provenance):
        return "agent.provenance_invalid"
    if not isinstance(result.claims, Claims):
        return "agent.claims_untyped"
    return None


def _claims_error(claims: Claims, context: RunContext) -> str | None:
    if claims.tenant_id != context.tenant_id:
        return "agent.tenant_mismatch"
    claimed, held = TIER_RANK.get(claims.tier), TIER_RANK.get(context.risk_tier)
    if claimed is None or held is None or claimed > held:
        return "agent.tier_widened"
    if not set(claims.scopes) <= context.scopes:
        return "agent.scope_widened"
    # A connector holds no tool authority: tools come from the catalog and
    # `authorize()`, so even a plausible claim is wider than the empty set.
    if claims.tools:
        return "agent.tool_widened"
    return None


def _provenance_ok(provenance: Provenance) -> bool:
    if not isinstance(provenance, Provenance):
        return False
    values = (provenance.connector, provenance.agent, provenance.correlation_id)
    return all(value.strip() and len(value) <= MAX_FIELD for value in values)


def _evidence(result: AgentResult) -> dict[str, Any]:
    """Digests and counts only: a remote string never enters the ledger."""
    try:
        claims = result.claims
        return {
            "provenance_sha256": _provenance_digest(result.provenance),
            "claims_sha256": _claims_digest(claims),
            "tools": len(claims.tools),
            "scopes": len(claims.scopes),
            "answer_sha256": result.answer.sha256,
            "answer_bytes": result.answer.original_bytes,
        }
    except AttributeError:  # a shape no adapter may return; still audited
        return {"untyped": True}


def _provenance_digest(provenance: Provenance) -> str:
    return arguments_hash(
        {
            "connector": provenance.connector,
            "agent": provenance.agent,
            "correlation_id": provenance.correlation_id,
        }
    )


def _claims_digest(claims: Claims) -> str:
    return arguments_hash(
        {
            "tenant_id": claims.tenant_id,
            "tools": sorted(claims.tools),
            "scopes": sorted(claims.scopes),
            "tier": claims.tier,
        }
    )


def _record(audit: Ledger, context: RunContext, event_type: str, payload: dict[str, Any]) -> None:
    audit.append(
        tenant_id=context.tenant_id,
        event_type=event_type,
        actor_type="agent",
        actor_id=context.agent_id,
        payload={"run_id": context.run_id, **payload},
    )


__all__ = [
    "ACCEPTED",
    "REFUSED",
    "AgentConnector",
    "AgentResult",
    "Claims",
    "ConnectorRefused",
    "Enquiry",
    "LocalConnector",
    "Provenance",
    "accept",
    "answer",
    "delegate",
    "local_connector",
]
