"""The contract between the edge and the durable layer.

The API and the console import this module and nothing from `citadel.workflows`.
That package pulls the activity modules in, and those import the detector, Qdrant,
the model client and the eval graders: `import citadel.api.app` loaded 61 modules
to reach three dataclasses and two names, so a bug in any of them was an ingress
outage (#248). Nothing here may import a third party or anything from
`citadel.workflows`, and `tests/test_import_boundary.py` holds that line.

Temporal moves these payloads between processes, so they stay plain dataclasses
with JSON-friendly fields. The workflow and signal names are strings the two sides
agree on, not classes the edge has to import to reach `.run`.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Final


def is_uuid(value: str) -> bool:
    """A path parameter that is not a UUID cannot name a row: a 404, not a 500."""
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


# Names, not classes: the API starts the orchestrator and signals a parked child
# by the name the worker registered, so it never imports a definition (#248).
RUN_WORKFLOW: Final = "RunWorkflow"
SPECIALIST_WORKFLOW: Final = "SpecialistWorkflow"
EVAL_WORKFLOW: Final = "EvalSampleWorkflow"
APPROVE_SIGNAL: Final = "approve"

# The label a fetch or a tool result carries when its text came from outside the
# conversation. It lives with the contract because a workflow composes a tool
# result into its history and has to name the label without importing the
# research package; `citadel.research.labels` re-exports it.
UNTRUSTED: Final = "untrusted_external"

ORCHESTRATOR_QUEUE: Final = "orchestrator"

TASK_QUEUES: Final = {
    ORCHESTRATOR_QUEUE: ORCHESTRATOR_QUEUE,
    "docker": "docker",
    "github": "github",
    "researcher": "researcher",
}

# Online sampling has its own queue (#247): a slow detector or MLflow must not
# occupy the orchestrator's or a specialist's activity slots.
EVAL_QUEUE: Final = "evals"
WORKER_QUEUES: Final = {**TASK_QUEUES, "evals": EVAL_QUEUE}

# Seconds. The API reads CITADEL_APPROVAL_TTL_SECONDS once, at submit, and
# records the value in the workflow input; the workers never read the environment
# for it (#245). That is what makes the approval timer a recorded decision rather
# than a global a restarted worker can silently change under a replay. This is
# the value used when nothing supplies one, matching ADR-009's five minutes.
DEFAULT_APPROVAL_TTL_SECONDS: Final = 300
MAX_ATTEMPTS: Final = 3
# A planned run may gate at most this many specialist nodes (ADR-032). It bounds
# the plan schema and the run token's lifetime: every node may spend one approval
# wait, so the API mints a TTL that covers the worst case.
MAX_PLAN_NODES: Final = 4


@dataclass
class ToolCall:
    run_id: str
    tenant_id: str
    user_id: str
    agent_id: str
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    # Content labels the run accumulated from what it has read so far
    # (untrusted_external, prompt_injection). The orchestrator fills them from
    # every earlier observation, so an approval request can show the approver
    # the taint the run carries, and the agent-approval path (ADR-028) can
    # refuse a call flagged prompt_injection.
    content_flags: list[str] = field(default_factory=list)
    approval_ref: str | None = None
    # The API-minted run token the sandbox verifies. Identity comes from it, so
    # the body's agent string is a claim the runner checks, never trusts.
    run_token: str = ""
    # The child's own Temporal id, filled in by the specialist from its runtime
    # info. The approval row stores it, so the API signals the workflow that
    # actually parked instead of rebuilding an id from run and tool.
    workflow_id: str = ""
    # Seconds this call may wait for a decision. Part of the child's input, so
    # the timer it arms is in the history and a replay cannot change it (#245).
    approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS


@dataclass(frozen=True)
class EvalSample:
    """A finished run offered to the online sampler, on its own queue."""

    run_id: str
    tenant_id: str


@dataclass
class PolicyOutcome:
    outcome: str  # allow | requires_approval | deny
    rule_id: str
    reason: str
    tier: str


@dataclass
class ApprovalDecision:
    approved: bool
    approver: str
    reason: str
    # The audit event id of the decision, not a credential: the operator
    # resolves it server-side and consumes it once.
    approval_ref: str | None = None


@dataclass
class ToolResult:
    status: str  # executed | denied | failed | replayed
    tool: str
    rule_id: str
    detail: str
    idempotency_key: str = ""
    replayed: bool = False
    output: dict[str, Any] = field(default_factory=dict)
    # The digest of the output as the tool service returned it, before this
    # process capped it for the record.
    output_sha256: str = ""
    output_bytes: int = 0
    output_truncated: bool = False
    # Digest of the stream the record could not carry in full; the body is in
    # tool_outputs when output_stored is true.
    output_ref: str = ""
    output_stored: bool = False
    # Content labels the payload itself carries (untrusted_external,
    # prompt_injection). `run.end.safety_flags` copies them, so the label is in
    # the trajectory and not only in the text the model read.
    content_flags: list[str] = field(default_factory=list)


@dataclass
class RunInput:
    run_id: str
    tenant_id: str
    user_id: str
    agent_id: str
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    # A task run carries its instruction here instead of naming a tool; the
    # orchestrator then loops until the model answers or the budget runs out.
    task: str = ""
    model_alias: str = ""
    prompt_pack_version: str = ""
    # The subject's entitlement set at submit time; part of the cache partition.
    entitlements: list[str] = field(default_factory=list)
    # Twelve, amended from ADR-032's ten after live measurement: a two-node plan
    # with a tool-using diagnosis spent plan 1 + docker 7 + gate 1 + github 2 +
    # synthesis 1. It is a ceiling, not spend; three was too few even for a
    # single pack that called three T0 tools and never got a step to answer (#274).
    max_steps: int = 12
    # Minted by the API at POST /runs, one per routed candidate (ADR-032). Every
    # sandbox call re-presents the token for its own agent, so a workload on the
    # internal network cannot act as an agent it has no token for. A single-pack
    # run is a one-entry map.
    run_tokens: dict[str, str] = field(default_factory=dict)
    # Set once by the API from CITADEL_APPROVAL_TTL_SECONDS, then carried to every
    # `ToolCall` this run proposes (#245).
    approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS


@dataclass
class RunEnd:
    run_id: str
    tenant_id: str
    outcome: str
    citation_ids: list[str] = field(default_factory=list)
    safety_flags: list[str] = field(default_factory=list)
    # The model's gated answer, bounded. A submitted run has no other surface a
    # person can read, and `run.end` is already the event they look at.
    answer: str = ""
    # What the retrieval cited, as a reader can use it: document, revision, score. The
    # ledger keeps `citation_ids` only (its schema pins the run.end payload); the trace has
    # room to say which document each id belongs to.
    sources: list[dict[str, Any]] = field(default_factory=list)
    # The task as submitted. It exists so the closing write to the trace's root span can
    # re-send the request: a second write to a span id replaces the first. The ledger still
    # stores only its hash; this field is never persisted.
    task: str = ""
