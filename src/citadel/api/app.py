"""Citadel API: authenticated ingress, tenant extraction and run creation.

Every route except /healthz requires a verified Keycloak token carrying a
tenant claim. Missing tenant, missing token or an unreachable identity
provider all fail closed.
"""

# No `from __future__ import annotations`: FastAPI must see the real Depends
# objects, and the dependency is a closure over create_app's arguments.
import asyncio
import hashlib
import json
import logging
import math
import os
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Annotated, Any, Final, Literal

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from citadel import __version__, dlp, metrics, telemetry, tool_outputs
from citadel.approval_requests import (
    claim_request,
    close_request,
    existing_decision,
    set_request_status,
)
from citadel.audit import AuditLedger
from citadel.contracts import (
    APPROVE_SIGNAL,
    DEFAULT_APPROVAL_TTL_SECONDS,
    MAX_PLAN_NODES,
    ORCHESTRATOR_QUEUE,
    RUN_WORKFLOW,
    ApprovalDecision,
    RunInput,
)
from citadel.db import tenant_connection
from citadel.entitlements import Entitlements
from citadel.env import schema_endpoints, secret
from citadel.hashing import arguments_hash
from citadel.identity import (
    IdentityError,
    KeycloakVerifier,
    Principal,
    mint_run_token,
    verify_run_token,
)
from citadel.identity.run_token import API_AUDIENCE, DEFAULT_TTL_SECONDS, private_key_from_env
from citadel.limits import MAX_REASON_CHARS, BoundedArguments
from citadel.policy import (
    ApprovalAuthorization,
    AuthorizationRequest,
    PolicyError,
    RelationChecker,
    authorize,
    authorize_approval,
)
from citadel.policy.openfga import build_checker
from citadel.ratelimit import RunBudget, approvals_per_minute, runs_per_minute
from citadel.reads import AUDIT_SORTS, PAGE_LIMIT, RUN_SORTS, AuditQuery, RunQuery, order_by
from citadel.retrieval.errors import QueryRefused
from citadel.routing import SELECTED, Route, RoutingError, load_table
from citadel.routing import route as select_specialists
from citadel.runs import PostgresRunStore
from citadel.skills import SkillPack, SkillPackError, SkillPackMissing, load_pack

DLP_URL = os.environ.get("CITADEL_DLP_URL", "http://presidio:3000")

# The mint TTL must outlive the slowest legitimate execution: a T1 call parks
# for the whole approval TTL between authorisation and the write, and the
# worker, runner and operator now verify the token at execution time too
# (issue #237). The margin covers what the executor may still take once the
# wait ends; a token past its expiry refuses, it never extends.
EXECUTION_MARGIN_SECONDS: Final = 120
# The console's roles. A read route applies this once, here, rather than each
# view re-deriving it from the token (#248).
READ_ROLES: Final = frozenset({"operator", "approver", "viewer", "admin", "auditor"})

# The one reader of CITADEL_APPROVAL_TTL_SECONDS (#245). It is ingress
# configuration: the value is recorded in the run's input, the child's timer and
# the pending row's `expires_at`, so the workers, the console and the operator
# all work from what the run started with instead of from their own environments.
APPROVAL_TTL_SECONDS: Final = int(
    os.environ.get("CITADEL_APPROVAL_TTL_SECONDS", str(DEFAULT_APPROVAL_TTL_SECONDS))
)


def _is_uuid(value: str) -> bool:
    """A path parameter that is not a UUID cannot name a row: a 404, not a 500."""
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _run_json(row: Any) -> dict[str, Any]:
    run_id, tenant_id, user_id, agent_id, tier, status, created, planned = row
    return {
        "id": str(run_id),
        "tenant_id": tenant_id,
        "user_id": user_id,
        "agent_id": agent_id,
        "risk_tier": tier,
        "status": status,
        "created_at": created,
        # A plan marker, so a multi-pack run is visible without opening it.
        "planned": bool(planned),
    }


def _event_json(row: Any) -> dict[str, Any]:
    seq, event_type, actor_type, actor_id, payload, created = row
    return {
        "seq": seq,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "payload": payload,
        "created_at": created,
    }


def _call_json(row: Any) -> dict[str, Any]:
    tool, status, created = row
    return {"tool": tool, "status": status, "created_at": created}


def _pending_json(row: Any) -> dict[str, Any]:
    request_id, run_id, tool, agent_id, tier, requested_by, created, flags, expires = row
    return {
        "id": str(request_id),
        "run_id": str(run_id),
        "tool": tool,
        "agent_id": agent_id,
        "tier": tier,
        "requested_by": requested_by,
        "created_at": created,
        "content_flags": flags,
        "expires_at": expires,
    }


APPROVAL_FIELDS: Final = (
    "id",
    "run_id",
    "tool",
    "agent_id",
    "arguments",
    "tier",
    "rule_id",
    "requested_by",
    "status",
    "created_at",
    "content_flags",
    "diff",
    "diff_error",
    "expires_at",
)

# The run list's filter clauses, one per field of `RunQuery.filters()`.
def _like(value: str) -> str:
    """One bound ILIKE pattern with the caller's wildcard characters literal."""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


RUN_CLAUSES: Final = " AND ".join(
    (
        "(%s = '' OR id::text ILIKE %s ESCAPE '\\')",
        "(%s = '' OR user_id ILIKE %s ESCAPE '\\')",
        "(%s = '' OR agent_id ILIKE %s ESCAPE '\\')",
        "(%s = '' OR risk_tier ILIKE %s ESCAPE '\\')",
        "(%s = '' OR status ILIKE %s ESCAPE '\\')",
    )
)


def _approval_json(row: Any) -> dict[str, Any]:
    body: dict[str, Any] = dict(zip(APPROVAL_FIELDS, row, strict=True))
    body["id"] = str(body["id"])
    body["run_id"] = str(body["run_id"])
    return body


def _audit_page(conn: Any, view: AuditQuery) -> list[Any]:
    """One filtered, sorted page of the tenant's ledger."""
    order = order_by(AUDIT_SORTS, view.sort, view.dir, "seq")
    rows: list[Any] = conn.execute(
        # The ORDER BY target is a whitelisted column; the filters are bound.
        # nosemgrep: python.fastapi.db.generic-sql-fastapi.generic-sql-fastapi
        "SELECT seq, event_type, actor_type, actor_id, payload, created_at"  # nosec B608
        " FROM audit_events"
        " WHERE (%s = '' OR event_type = %s)"
        " AND (%s = '' OR actor_id ILIKE %s ESCAPE '\\')"
        " AND (%s = '' OR payload::text ILIKE %s ESCAPE '\\')"
        f" ORDER BY {order} LIMIT %s",
        (
            view.event_type,
            view.event_type,
            view.actor,
            _like(view.actor),
            view.q,
            _like(view.q),
            PAGE_LIMIT,
        ),
    ).fetchall()
    return rows


def _events_for_run(conn: Any, run_id: str) -> tuple[list[Any], list[Any]]:
    """A run's ledger events and tool calls, in the order the console shows them."""
    events = conn.execute(
        "SELECT seq, event_type, actor_type, actor_id, payload, created_at"
        " FROM audit_events WHERE payload->>'run_id' = %s ORDER BY seq",
        (run_id,),
    ).fetchall()
    calls = conn.execute(
        "SELECT tool, status, created_at FROM tool_calls"
        " WHERE run_id = %s::uuid ORDER BY created_at",
        (run_id,),
    ).fetchall()
    return events, calls


def run_token_ttl(candidates: int = 1) -> int:
    # A planned run can spend one approval wait per node (ADR-032), and a node can
    # only run a candidate's pack, so the candidate count bounds the worst case.
    # A single-pack run keeps today's TTL; a compound one gets what it needs.
    nodes = max(1, min(candidates, MAX_PLAN_NODES))
    return max(
        DEFAULT_TTL_SECONDS,
        nodes * APPROVAL_TTL_SECONDS + EXECUTION_MARGIN_SECONDS,
    )


class AuthorizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str
    tool: str
    run_id: str


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The pending row's id, not (run, tool): a run can propose the same tool
    # twice, and only the row names the child that actually parked (#244).
    request_id: uuid.UUID
    run_id: str
    tool: str
    agent_id: str
    # Bounded at parse time: an oversize payload is refused before it reaches
    # the ledger, the detector or a workflow signal (see `citadel.limits`).
    arguments: BoundedArguments = {}
    approved: bool
    reason: str = Field(max_length=MAX_REASON_CHARS)


@dataclass(frozen=True)
class RoutingRecord:
    """One selection, as the ledger and the trace record it."""

    selection: Route
    source: str
    table_digest: str
    task_sha256: str


@dataclass(frozen=True)
class Approver:
    """A verified decision-maker: a Keycloak user or a run-token agent.

    The two identities are never merged: an agent acts in its own name, with the
    user it runs for recorded as `on_behalf_of`, so the ledger can tell them apart.
    """

    tenant_id: str
    actor_type: str  # user | agent
    actor_id: str
    on_behalf_of: str | None = None
    roles: frozenset[str] = frozenset()
    run_id: str | None = None


class RunRequest(BaseModel):
    # A client must not be able to smuggle a tenant or user into the body.
    model_config = ConfigDict(extra="forbid")

    # Absent means the router selects (ADR-031). It stays an explicit override for
    # tests, the red-team harness and operators who know the pack they want (#446).
    agent_id: str | None = Field(default=None, min_length=1)
    # No scopes field: the run carries the caller's verified Keycloak roles, so
    # a body cannot widen its own authority, and accepting the key only invited
    # the belief that it could (#305). The tier is written to the ledger and the
    # trace, so an unranked value would mislabel the audit record.
    risk_tier: Literal["T0", "T1", "T2"] = "T0"
    # Provenance the trajectory needs. An absent alias means the worker routes
    # the tier over the DLP-gated task (ADR-018 decision 4); a present one is an
    # explicit override, like agent_id, for tests and operators who know the
    # model they want (ADR-031 decision 2).
    prompt_pack_version: str | None = Field(default=None, min_length=1)
    model_alias: str | None = Field(default=None, min_length=1)
    # A task turns the run into a model-driven one and starts its workflow. No
    # task means the API only records the run, which is what the tenancy and
    # policy tests rely on.
    task: str = Field(default="", max_length=8000)


async def _connect_temporal() -> Any:
    """One connection settings object: the address and namespace come from env."""
    from temporalio.client import Client

    return await Client.connect(
        os.environ.get("TEMPORAL_ADDRESS", "temporal:7233"),
        namespace=os.environ.get("TEMPORAL_NAMESPACE", "default"),
    )


async def temporal_client(app: FastAPI) -> Any:
    """This app's one Temporal connection, created on first use (#248).

    Both workflow routes used to connect for every request, which put a
    handshake on the approval path and churned connections under load. It is
    lazy rather than opened at start-up so ingress still boots when Temporal is
    down: a submit then fails, recorded, exactly as it did before.
    """
    cached = getattr(app.state, "temporal", None)
    if cached is not None:
        return cached
    lock: asyncio.Lock | None = getattr(app.state, "temporal_lock", None)
    if lock is None:
        lock = asyncio.Lock()
        app.state.temporal_lock = lock
    async with lock:
        cached = getattr(app.state, "temporal", None)
        if cached is None:
            cached = await _connect_temporal()
            app.state.temporal = cached
    return cached


async def start_run(app: FastAPI, item: RunInput) -> None:
    """Submit the orchestrator workflow for a created run.

    The workflow is named, not imported: the edge owns no workflow definition.
    The run id is the workflow id, so a second submit for the same run is a
    duplicate rather than a second execution.
    """
    client = await temporal_client(app)
    await client.start_workflow(
        RUN_WORKFLOW,
        item,
        id=f"run-{item.run_id}",
        task_queue=ORCHESTRATOR_QUEUE,
    )


async def signal_decision(app: FastAPI, workflow_id: str, decision: ApprovalDecision) -> None:
    """Resume the parked child by signal name, on the shared connection (#248)."""
    client = await temporal_client(app)
    await client.get_workflow_handle(workflow_id).signal(APPROVE_SIGNAL, decision)


def _verifier_from_env() -> KeycloakVerifier:
    try:
        issuer = os.environ["KEYCLOAK_ISSUER"]
    except KeyError as exc:
        # Unconfigured identity is a denial, never an anonymous pass-through.
        raise IdentityError("identity provider is not configured") from exc
    audience = os.environ.get("KEYCLOAK_AUDIENCE", "citadel-agent")
    # Issuer and JWKS URL differ: the issuer is the public hostname users see,
    # while the API reaches Keycloak over the internal network.
    jwks_url = os.environ.get("KEYCLOAK_JWKS_URL", f"{issuer}/protocol/openid-connect/certs")
    keys = jwt.PyJWKClient(jwks_url, cache_keys=True)
    return KeycloakVerifier(issuer=issuer, audience=audience, keys=keys)


def _entitlements(checker: RelationChecker, principal: Principal) -> list[str]:
    """The run's frozen ACL tags: the tenant plus every document it may read.

    One value, two consumers (ADR-030): the retrieval filter and the cache
    partition. A failed read refuses the run rather than narrowing it silently.
    """
    try:
        documents = checker.readable_documents(user=principal.user_id)
        return list(Entitlements.for_tenant(principal.tenant_id, documents=documents).tags)
    except (PolicyError, QueryRefused) as exc:
        raise HTTPException(
            status_code=503, detail=f"entitlements could not be resolved: {exc}"
        ) from exc


def create_app(
    *,
    verifier: KeycloakVerifier | None = None,
    dsn: str | None = None,
    private_key: Ed25519PrivateKey | None = None,
    checker: RelationChecker | None = None,
    budget: RunBudget | None = None,
) -> FastAPI:
    # The schema is a complete map of the attack surface, so it is served only
    # when an environment opts in (#220, #233). Read per app, not at import, so
    # tests can toggle it by rebuilding the app.
    # One budget per app, so a rebuilt app in a test starts from a full bucket.
    run_budget = budget if budget is not None else RunBudget(runs_per_minute())
    decision_budget = RunBudget(approvals_per_minute())

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        yield
        # The one Temporal connection is the app's, so the app closes it (#248).
        client = getattr(application.state, "temporal", None)
        if client is not None:
            await client.close()
            application.state.temporal = None

    app = FastAPI(
        title="Citadel API",
        version=__version__,
        lifespan=lifespan,
        **schema_endpoints(opt_in=True),
    )
    # The trace's free-text fields export only through the DLP gate: even with the
    # explicit CITADEL_TRACE_CONTENT=full opt-in, a refused field ships as its hash.
    telemetry.configure("citadel-api", text_gate=dlp.trace_gate(DLP_URL))

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/metrics", include_in_schema=False)
    def prometheus_metrics(
        authorization: Annotated[str | None, Header()] = None,
    ) -> Response:
        """The scrape endpoint: a bearer token, aggregate counters, no tenant labels."""
        try:
            metrics.check_scrape_auth(authorization)
        except metrics.ScrapeRefused as exc:
            headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
            raise HTTPException(status_code=exc.status, detail=exc.reason, headers=headers) from exc
        return Response(content=metrics.render(), media_type=metrics.CONTENT_TYPE)

    def _active_verifier() -> KeycloakVerifier:
        """The app's verifier, built on first use so its JWKS cache survives (#355).

        A per-call PyJWKClient put a Keycloak fetch on every authenticated request.
        Missing identity env still raises IdentityError rather than defaulting.
        """
        if verifier is not None:
            return verifier
        cached: KeycloakVerifier | None = getattr(app.state, "verifier", None)
        if cached is None:
            cached = _verifier_from_env()
            app.state.verifier = cached
        return cached

    def current_principal(
        authorization: Annotated[str | None, Header()] = None,
    ) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        active = _active_verifier()
        try:
            return active.verify(authorization.removeprefix("Bearer ").strip())
        except IdentityError as exc:
            # Never fall back to a default tenant or an anonymous principal. The
            # provider's text can quote the token or the key it failed against,
            # so it is logged and the caller gets a constant (#305).
            logging.getLogger(__name__).warning("bearer verification failed: %s", exc)
            raise HTTPException(status_code=401, detail="invalid bearer token") from exc

    def _charge(
        budget: RunBudget,
        principal: tuple[str, str],
        *,
        counter: Callable[[], None],
        detail: str,
    ) -> None:
        """Take one token, or refuse with 429 and the wait the bucket reports.

        A refusal is counted, never written to the ledger: the limiter exists to
        stop a loop becoming work, and an append per refused request would be
        that work (and a 500 whenever the database is the thing that is down).
        """
        wait = budget.take(*principal)
        if wait is None:
            return
        counter()
        raise HTTPException(
            status_code=429,
            detail=detail,
            headers={"Retry-After": str(max(1, math.ceil(wait)))},
        )

    def budgeted_principal(
        principal: Annotated[Principal, Depends(current_principal)],
    ) -> Principal:
        """The authenticated caller, with one run charged to their budget.

        Charged before the handler runs, so a refused request never reaches the
        database, and before the body is inspected, so an exhausted credential
        cannot use 4xx detail to probe which agents exist.
        """
        _charge(
            run_budget,
            (principal.tenant_id, principal.user_id),
            counter=metrics.run_refused,
            detail="run budget exhausted; retry after the given delay",
        )
        return principal

    def current_approver(
        authorization: Annotated[str | None, Header()] = None,
    ) -> Approver:
        """Authenticate a human approver or an agent approver.

        A Keycloak token is tried first; a run token is the only other accepted
        credential, and its agent identity comes from the verified claims. There is
        no anonymous path, and the tenant is never taken from the body.
        """
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        token = authorization.removeprefix("Bearer ").strip()
        active = _active_verifier()
        try:
            principal = active.verify(token)
        except IdentityError:
            return _agent_approver(token)
        return Approver(
            tenant_id=principal.tenant_id,
            actor_type="user",
            actor_id=principal.user_id,
            roles=principal.roles,
        )

    def _agent_approver(token: str) -> Approver:
        """The second credential: a run token, whose agent identity is verified.

        Reached only after the user token was refused, and it refuses in turn rather
        than falling back: no verified run token means no approver.
        """
        try:
            key = _key()
        except (KeyError, IdentityError, ValueError) as exc:
            raise HTTPException(status_code=503, detail="api cannot verify run tokens") from exc
        try:
            context = verify_run_token(token, key.public_key(), audience=API_AUDIENCE)
        except IdentityError as exc:
            # Same constant as the user path: which credential was tried, and
            # why it failed, is not the caller's to learn (#305).
            logging.getLogger(__name__).warning("approval verification failed: %s", exc)
            raise HTTPException(status_code=401, detail="invalid bearer token") from exc
        return Approver(
            tenant_id=context.tenant_id,
            actor_type="agent",
            actor_id=context.agent_id,
            on_behalf_of=context.user_id,
            run_id=context.run_id,
        )

    def _checker() -> RelationChecker:
        if checker is not None:
            return checker
        cached: RelationChecker | None = getattr(app.state, "checker", None)
        if cached is None:
            cached = build_checker(
                os.environ.get("OPENFGA_API_URL", "http://openfga:8080"),
                os.environ.get("OPENFGA_STORE_NAME", "citadel"),
            )
            app.state.checker = cached
        return cached

    def _dsn() -> str:
        return dsn if dsn is not None else secret("CITADEL_DB_DSN")

    def _key() -> Ed25519PrivateKey:
        if private_key is not None:
            return private_key
        cached: Ed25519PrivateKey | None = getattr(app.state, "run_token_key", None)
        if cached is None:
            cached = private_key_from_env(secret("CITADEL_RUN_TOKEN_PRIVATE_KEY"))
            app.state.run_token_key = cached
        return cached

    def _pack(agent: str) -> SkillPack:
        try:
            return load_pack(agent)
        except SkillPackMissing as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except SkillPackError as exc:
            # The deployment is broken, the request is not: do not invite a retry.
            raise HTTPException(status_code=503, detail=f"skill pack unusable: {exc}") from exc

    def _override(agent: str, body: RunRequest) -> tuple[Route, str]:
        if body.prompt_pack_version is None:
            raise HTTPException(
                status_code=400,
                detail="agent_id and prompt_pack_version travel together; send both or neither",
            )
        return (
            Route(
                candidates=(agent,),
                primary=agent,
                matched_rule_ids=(),
                decision=SELECTED,
            ),
            "",
        )

    def _routed(body: RunRequest) -> tuple[Route, str]:
        if body.prompt_pack_version is not None:
            raise HTTPException(
                status_code=400,
                detail="prompt_pack_version names a pack; send agent_id with it, or neither",
            )
        if not body.task:
            raise HTTPException(status_code=400, detail="a run with no task must name an agent")
        try:
            table = load_table()
        except RoutingError as exc:
            raise HTTPException(status_code=503, detail=f"routing table unusable: {exc}") from exc
        return select_specialists(body.task, table), table.digest

    def _select(body: RunRequest) -> tuple[Route, str, str]:
        """The candidates, the table digest and where the choice came from.

        An override is the caller's explicit choice and is still validated. A
        routed run cannot outrun the table, and a table the deployment cannot
        trust is a 503: the request is fine, the deployment is not.
        """
        if body.agent_id is not None:
            selection, digest = _override(body.agent_id, body)
            return selection, digest, "override"
        selection, digest = _routed(body)
        return selection, digest, "intent"

    def _primary_pack(selection: Route, body: RunRequest) -> SkillPack:
        """Load the primary pack and check the caller's label against it."""
        pack = _pack(selection.primary)
        if body.prompt_pack_version is not None and body.prompt_pack_version != pack.name:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"unknown prompt_pack_version {body.prompt_pack_version!r};"
                    f" agent {selection.primary!r} runs {pack.name!r}"
                ),
            )
        return pack

    def _mint_tokens(
        principal: Principal, run_id: str, selection: Route, risk_tier: str
    ) -> dict[str, str]:
        """One token per routed candidate: a plan may only run a pack it holds."""
        key = _key()
        ttl = run_token_ttl(len(selection.candidates))
        return {
            candidate: mint_run_token(
                principal,
                agent_id=candidate,
                scopes=frozenset(principal.roles),
                risk_tier=risk_tier,
                private_key=key,
                run_id=run_id,
                ttl_seconds=ttl,
            )[0]
            for candidate in selection.candidates
        }

    def _routing_payload(run_id: str, record: RoutingRecord) -> dict[str, Any]:
        """No task text, no rule pattern, and the digest proves which table chose."""
        selection = record.selection
        return {
            "run_id": run_id,
            "source": record.source,
            "decision": selection.decision,
            "agent_id": selection.primary,
            "candidates": list(selection.candidates),
            "matched_rule_ids": list(selection.matched_rule_ids),
            "table_sha256": record.table_digest,
            "task_sha256": record.task_sha256,
        }

    def _record_routing(run_id: str, principal: Principal, record: RoutingRecord) -> None:
        selection = record.selection
        ref = AuditLedger(_dsn()).append(
            tenant_id=principal.tenant_id,
            event_type="routing.decision",
            actor_type="user",
            actor_id=principal.user_id,
            payload=_routing_payload(run_id, record),
        )
        telemetry.record_span(
            "routing.decision",
            run_id=run_id,
            audit_id=ref.audit_id,
            tenant_id=principal.tenant_id,
            agent_id=selection.primary,
            source=record.source,
            decision=selection.decision,
            candidates=list(selection.candidates),
        )

    def _abandon(run_id: str, principal: Principal, exc: Exception) -> None:
        """The workflow did not start: close the run and keep the failure visible."""
        with tenant_connection(_dsn(), principal.tenant_id) as conn:
            conn.execute("UPDATE runs SET status = 'failed' WHERE id = %s", (run_id,))
        AuditLedger(_dsn()).append(
            tenant_id=principal.tenant_id,
            event_type="run.end",
            actor_type="user",
            actor_id=principal.user_id,
            payload={
                "run_id": run_id,
                "outcome": "failed",
                "citation_ids": [],
                "safety_flags": ["workflow_not_started"],
            },
        )
        # The transport error can name a host, a namespace or a token:
        # it goes to the log, and the caller is told only what happened.
        logging.getLogger(__name__).warning(
            "run %s recorded but its workflow did not start: %s", run_id, exc
        )
        raise HTTPException(
            status_code=503,
            detail=f"run {run_id} was recorded but its workflow did not start",
        ) from exc

    async def _submit(item: RunInput, run_id: str, principal: Principal) -> None:
        try:
            await start_run(app, item)
        except Exception as exc:
            _abandon(run_id, principal, exc)

    @app.post("/runs", status_code=201)
    async def create_run(
        body: RunRequest, principal: Annotated[Principal, Depends(budgeted_principal)]
    ) -> dict[str, Any]:
        selection, table_digest, source = _select(body)
        # Provenance is only reproducible if it names content this deployment
        # actually has, so the pack is loaded, never trusted. A routed run
        # records the primary pack; a plan records each node's own pack when it
        # exists (ADR-032).
        prompt_pack_version = _primary_pack(selection, body).name
        # Resolved before anything is claimed: a policy read that fails refuses
        # the run with no row behind it.
        entitlements = _entitlements(_checker(), principal) if body.task else []
        # Empty means the worker routes the tier; the decided model comes back in
        # `routing.model_decision` before the first call (ADR-018 decision 4).
        model_alias = body.model_alias or ""
        run_id = str(uuid.uuid4())
        run_tokens = _mint_tokens(principal, run_id, selection, body.risk_tier)
        with tenant_connection(_dsn(), principal.tenant_id) as conn:
            conn.execute(
                "INSERT INTO runs (id, tenant_id, user_id, agent_id, risk_tier)"
                " VALUES (%s, %s, %s, %s, %s)",
                (
                    run_id,
                    principal.tenant_id,
                    principal.user_id,
                    selection.primary,
                    body.risk_tier,
                ),
            )
        # Written after the row exists, so a recorded trajectory always names a
        # real run. If this fails the request fails and no run is claimed.
        # What the trace's root span carries. The task text stays out of both stores; the
        # hash proves which text ran. The worker re-sends this dict when it closes the span,
        # because a second write to a span id replaces the first rather than merging.
        trace_inputs: dict[str, Any] = {
            "task_sha256": hashlib.sha256(body.task.encode()).hexdigest() if body.task else "",
            "task_chars": len(body.task or ""),
            "tenant_id": principal.tenant_id,
            "agent_id": selection.primary,
            "model_alias": model_alias,
            "risk_tier": body.risk_tier,
        }
        ref = AuditLedger(_dsn()).append(
            tenant_id=principal.tenant_id,
            event_type="run.start",
            actor_type="user",
            actor_id=principal.user_id,
            payload={
                "run_id": run_id,
                "tenant_id": principal.tenant_id,
                "user_id": principal.user_id,
                "agent_id": selection.primary,
                "prompt_pack_version": prompt_pack_version,
                "model_alias": model_alias,
                "risk_tier": body.risk_tier,
                "task_sha256": trace_inputs["task_sha256"],
                "task_chars": trace_inputs["task_chars"],
                "trace_inputs": trace_inputs,
            },
        )
        telemetry.record_root_span(
            "run.start",
            run_id=run_id,
            audit_id=ref.audit_id,
            tenant_id=principal.tenant_id,
            agent_id=selection.primary,
            risk_tier=body.risk_tier,
            prompt_pack_version=prompt_pack_version,
            model_alias=model_alias,
            # The text goes to the span, never to the ledger: the ledger keeps the hash.
            # In full mode the process's gate (configure below) screens it first; a
            # refused field ships as its hash.
            inputs={**trace_inputs, "task": body.task or ""},
        )
        _record_routing(
            run_id,
            principal,
            RoutingRecord(
                selection=selection,
                source=source,
                table_digest=table_digest,
                task_sha256=str(trace_inputs["task_sha256"]),
            ),
        )
        if body.task:
            await _submit(
                RunInput(
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    user_id=principal.user_id,
                    agent_id=selection.primary,
                    tool="",
                    task=body.task,
                    model_alias=model_alias,
                    prompt_pack_version=prompt_pack_version,
                    entitlements=entitlements,
                    run_tokens=run_tokens,
                    approval_ttl_seconds=APPROVAL_TTL_SECONDS,
                ),
                run_id,
                principal,
            )

        return {
            "run_id": run_id,
            "tenant_id": principal.tenant_id,
            "agent_id": selection.primary,
            "candidates": list(selection.candidates),
        }

    def current_reader(
        principal: Annotated[Principal, Depends(current_principal)],
    ) -> Principal:
        """A caller who may read the ledger: one role set, applied once.

        The console renders every view from these routes, so the names it admits
        are decided here instead of being re-checked in five views (#248).
        """
        if principal.roles & READ_ROLES:
            return principal
        raise HTTPException(status_code=403, detail="no console role")

    @app.get("/runs")
    def list_runs(
        principal: Annotated[Principal, Depends(current_reader)],
        query: Annotated[RunQuery, Depends()],
    ) -> dict[str, Any]:
        """The run list the console renders: filters, one whitelisted sort, one page."""
        params: list[Any] = []
        for value in query.filters().values():
            params.extend([value, _like(value)])
        order = order_by(RUN_SORTS, query.sort, query.dir, "created")
        with tenant_connection(_dsn(), principal.tenant_id) as conn:
            # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query  # noqa: E501
            rows = conn.execute(
                # The ORDER BY target is a whitelisted column; the rest is bound.
                # nosemgrep: python.fastapi.db.generic-sql-fastapi.generic-sql-fastapi
                "SELECT id, tenant_id, user_id, agent_id, risk_tier, status, created_at,"
                " EXISTS (SELECT 1 FROM audit_events e WHERE e.tenant_id = runs.tenant_id"
                " AND e.event_type = 'plan.created'"
                " AND e.payload->>'run_id' = runs.id::text) AS planned"  # nosec B608
                " FROM runs WHERE " + RUN_CLAUSES + f" ORDER BY {order} LIMIT %s",
                (*params, PAGE_LIMIT),
            ).fetchall()
        return {
            "tenant_id": principal.tenant_id,
            "runs": [_run_json(row) for row in rows],
        }

    @app.get("/runs/{run_id}/events")
    def run_events(
        run_id: str,
        principal: Annotated[Principal, Depends(current_reader)],
    ) -> dict[str, Any]:
        """The ledger events and tool calls the console's run view renders.

        The run has to exist in the caller's tenant; RLS settles the rest.
        """
        if not _is_uuid(run_id):
            raise HTTPException(status_code=404, detail="run not found")
        with tenant_connection(_dsn(), principal.tenant_id) as conn:
            known = conn.execute("SELECT 1 FROM runs WHERE id = %s", (run_id,)).fetchone()
            if known is None:
                raise HTTPException(status_code=404, detail="run not found")
            events, calls = _events_for_run(conn, run_id)
        return {
            "run_id": run_id,
            "events": [_event_json(row) for row in events],
            "tool_calls": [_call_json(row) for row in calls],
        }

    @app.get("/approvals")
    def pending_approvals(
        principal: Annotated[Principal, Depends(current_reader)],
        status: str = "pending",
    ) -> dict[str, Any]:
        """The calls waiting on a human, as the console lists them.

        No write here (#245): the workflow closes the row when its own timer
        fires, so a GET decides nothing and the deadline is the workflow's.
        """
        if status != "pending":
            raise HTTPException(status_code=400, detail="only status=pending is served")
        with tenant_connection(_dsn(), principal.tenant_id) as conn:
            rows = conn.execute(
                "SELECT id, run_id, tool, agent_id, tier, requested_by, created_at,"
                " content_flags, expires_at FROM approval_requests"
                " WHERE status = 'pending' AND expires_at > now()"
                " ORDER BY created_at LIMIT %s",
                (PAGE_LIMIT,),
            ).fetchall()
        return {"approvals": [_pending_json(row) for row in rows]}

    @app.get("/approvals/{request_id}")
    def approval_detail(
        request_id: str,
        principal: Annotated[Principal, Depends(current_reader)],
    ) -> dict[str, Any]:
        """One approval row, with the arguments and diff the approver reads.

        `status` is derived, not stored: past the row's own deadline the workflow
        has denied the call, whatever a reader last wrote (#245).
        """
        if not _is_uuid(request_id):
            raise HTTPException(status_code=404, detail="approval not found")
        with tenant_connection(_dsn(), principal.tenant_id) as conn:
            row = conn.execute(
                "SELECT id, run_id, tool, agent_id, arguments, tier, rule_id,"
                " requested_by,"
                " CASE WHEN status = 'pending' AND expires_at <= now() THEN 'expired'"
                " ELSE status END,"
                " created_at, content_flags, diff, diff_error, expires_at"
                " FROM approval_requests WHERE id = %s::uuid",
                (request_id,),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="approval not found")
        return _approval_json(row)

    @app.get("/audit")
    def audit_log(
        principal: Annotated[Principal, Depends(current_reader)],
        query: Annotated[AuditQuery, Depends()],
    ) -> dict[str, Any]:
        """One filtered page of the tenant's ledger: the console's audit view."""
        with tenant_connection(_dsn(), principal.tenant_id) as conn:
            rows = _audit_page(conn, query.stripped())
        return {"events": [_event_json(row) for row in rows]}

    @app.get("/runs/{run_id}/outputs/{digest}")
    def read_output(
        run_id: str,
        digest: str,
        principal: Annotated[Principal, Depends(current_principal)],
    ) -> dict[str, Any]:
        """Read back a tool stream the event history could not carry in full.

        The run has to exist in the caller's tenant, and RLS decides the rest: a
        digest is content-addressed, so two tenants holding identical bytes are two
        rows, and neither can read the other's.
        """
        with tenant_connection(_dsn(), principal.tenant_id) as conn:
            known = conn.execute("SELECT 1 FROM runs WHERE id = %s", (run_id,)).fetchone()
            if known is None:
                raise HTTPException(status_code=404, detail="run not found in this tenant")
            body = tool_outputs.fetch(conn, digest=digest)
        if body is None:
            raise HTTPException(status_code=404, detail="no stored output for that digest")

        AuditLedger(_dsn()).append(
            tenant_id=principal.tenant_id,
            event_type="tool.output.read",
            actor_type="user",
            actor_id=principal.user_id,
            payload={"run_id": run_id, "digest": digest, "bytes": len(body.encode("utf-8"))},
        )
        return {
            "run_id": run_id,
            "digest": digest,
            "bytes": len(body.encode("utf-8")),
            "output": body,
        }

    @app.post("/approvals")
    async def approve(
        body: ApprovalRequest,
        approver: Annotated[Approver, Depends(current_approver)],
    ) -> dict[str, Any]:
        workflow_id, decision, audit_id = await run_in_threadpool(_record_decision, body, approver)
        # Audit is written before the workflow is resumed. The row is closed only
        # after the signal lands, so a failed signal leaves the approval pending
        # and retryable instead of consumed for a workflow nobody resumed.
        try:
            await signal_decision(app, workflow_id, decision)
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "workflow %s did not accept the approval decision: %s", workflow_id, exc
            )
            await run_in_threadpool(
                set_request_status,
                dsn=_dsn(),
                tenant_id=approver.tenant_id,
                status="pending",
                request_id=str(body.request_id),
            )
            raise HTTPException(
                status_code=502,
                detail=f"workflow {workflow_id} did not accept the decision",
            ) from exc

        await run_in_threadpool(
            close_request,
            dsn=_dsn(),
            tenant_id=approver.tenant_id,
            request_id=str(body.request_id),
            approved=body.approved,
            approver=decision.approver,
            reason=decision.reason,
        )
        return {"audit_id": audit_id, "approved": body.approved}

    def _record_decision(
        body: ApprovalRequest, approver: Approver
    ) -> tuple[str, ApprovalDecision, str]:
        """Identity, row state, DLP and the audit row: everything but the signal.

        Split out of the route so the blocking work (psycopg, the detector) keeps
        running on a worker thread while the one Temporal call is awaited (#248).
        """
        # Charged after authentication and before any read, detector call, ledger
        # append or signal. Its own bucket: a console stuck retrying must not stop
        # colleagues creating runs.
        _charge(
            decision_budget,
            (approver.tenant_id, approver.actor_id),
            counter=metrics.approval_refused,
            detail="approval budget exhausted; retry after the given delay",
        )
        with tenant_connection(_dsn(), approver.tenant_id) as conn:
            run = conn.execute(
                "SELECT user_id, agent_id FROM runs WHERE id = %s", (body.run_id,)
            ).fetchone()
        if run is None:
            raise HTTPException(status_code=404, detail="run not found in this tenant")
        run_user, run_agent = str(run[0]), str(run[1])

        # Identity before row state: a caller who may not decide at all is
        # refused without learning whether anything is pending.
        if approver.actor_type == "user":
            if "approver" not in approver.roles:
                raise HTTPException(status_code=403, detail="approver role required")
            if run_user == approver.actor_id:
                # Separation of duties: nobody approves their own request.
                raise HTTPException(status_code=403, detail="cannot approve your own run")
            relation = "approver_role"
            decided_by = approver.actor_id
        else:
            if approver.run_id != body.run_id:
                raise HTTPException(
                    status_code=403,
                    detail={
                        "reason": "the agent run token does not name this run",
                        "rule_id": "approval.run_mismatch",
                    },
                )
            relation = "can_approve"
            decided_by = f"agent:{approver.tenant_id}/{approver.actor_id}"

        # The decision names the row, not (run, tool): the same run can ask for
        # the same tool twice, from two parked children, and each call needs its
        # own answer. The run and tool in the body stay as a consistency check,
        # because they name the call in the ledger, the DLP surfaces and the
        # signal.
        with tenant_connection(_dsn(), approver.tenant_id) as conn:
            row = conn.execute(
                "SELECT run_id, tool, content_flags, workflow_id, status,"
                # The deadline is the row's, on the database clock, so the API,
                # the console and the workflow cannot disagree about it (#245).
                " EXTRACT(EPOCH FROM (expires_at - now()))"
                " FROM approval_requests WHERE id = %s::uuid",
                (str(body.request_id),),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="approval not found in this tenant")
        row_run, row_tool, flags, parked, state, remaining = row
        remaining = float(remaining or 0)
        if str(state) == "pending" and remaining < 1:
            # The workflow's timer and this row share one deadline. Past it the
            # call is denied, so deciding it late is refused and the row says why.
            with tenant_connection(_dsn(), approver.tenant_id) as conn:
                conn.execute(
                    "UPDATE approval_requests SET status = 'expired', decided_at = now()"
                    " WHERE id = %s::uuid AND status = 'pending'",
                    (str(body.request_id),),
                )
            raise HTTPException(status_code=409, detail="approval expired")
        if (str(row_run), str(row_tool)) != (body.run_id, body.tool):
            raise HTTPException(
                status_code=409, detail="request_id does not name this run and tool"
            )
        # The taint is what the pending row records (ADR-028), read back here:
        # the caller's body never gets to claim the call is clean.
        content_flags = list(flags)
        # The row is the only durable record of which child workflow parked: its
        # id carries the task-run step, so run and tool cannot rebuild it.
        workflow_id = str(parked)

        if approver.actor_type != "user":
            verdict = authorize_approval(
                ApprovalAuthorization(
                    tenant_id=approver.tenant_id,
                    approving_agent=approver.actor_id,
                    origin_agent=run_agent,
                    approving_user=approver.on_behalf_of or "",
                    origin_user=run_user,
                    tool=body.tool,
                    content_flags=content_flags,
                ),
                _checker(),
            )
            if verdict.outcome != "allow":
                raise HTTPException(
                    status_code=403,
                    detail={"reason": verdict.reason, "rule_id": verdict.rule_id},
                )

        if str(state) != "pending":
            # A second click on a decided row, or a race with the TTL sweep:
            # deciding it again would double-count the answer.
            raise HTTPException(status_code=409, detail=f"approval is already {state}")
        if not workflow_id:
            raise HTTPException(status_code=409, detail="approval recorded no workflow to resume")

        # The approval preview is a rendering surface, so the arguments are
        # checked before they can be signed, audited or shown to a human. The
        # operator re-checks at execution; this closes the earlier surface.
        try:
            dlp.gate(
                json.dumps(body.arguments, ensure_ascii=False),
                surface="input",
                analyzer_url=DLP_URL,
            )
            # The reason is the one field a human types freely, usually under
            # pressure and often quoting the very secret that caused the incident.
            # It is gated too, on the `record` surface: PII is redacted in place, a
            # credential blocks. Only the redacted form is kept - the raw text is
            # replaced by its hash and a redaction count, so the ledger can prove
            # what was decided on without holding it.
            reason, reason_report = dlp.gate(
                body.reason,
                surface="record",
                analyzer_url=DLP_URL,
            )
        except dlp.DlpBlocked as exc:
            # A refused approval is an event the ledger must show, even though
            # nothing was signed and the decision never happened.
            blocked = AuditLedger(_dsn()).append(
                tenant_id=approver.tenant_id,
                event_type="dlp.event",
                actor_type=approver.actor_type,
                actor_id=decided_by,
                payload={"run_id": body.run_id, "tool": body.tool, **exc.report},
            )
            telemetry.record_span(
                "dlp.event",
                run_id=body.run_id,
                audit_id=blocked.audit_id,
                tool=body.tool,
                surface=str(exc.report.get("surface", "")),
                action=str(exc.report.get("action", "")),
                detector_version=str(exc.report.get("detector_version", "")),
            )
            raise HTTPException(
                status_code=exc.status, detail={"reason": exc.reason, "dlp": [exc.report]}
            ) from exc

        # Claim the row only now, after the slow detector calls: the first
        # decision moves it to `deciding`, a concurrent click or an expiry while
        # the detector ran finds no pending row and cannot double-signal.
        claimed = claim_request(
            dsn=_dsn(), tenant_id=approver.tenant_id, request_id=str(body.request_id)
        )
        if claimed is None:
            with tenant_connection(_dsn(), approver.tenant_id) as conn:
                fresh = conn.execute(
                    "SELECT status, EXTRACT(EPOCH FROM (expires_at - now()))"
                    " FROM approval_requests WHERE id = %s::uuid",
                    (str(body.request_id),),
                ).fetchone()
            if fresh is None:
                raise HTTPException(status_code=404, detail="approval not found in this tenant")
            fresh_state, fresh_remaining = str(fresh[0]), float(fresh[1] or 0)
            if fresh_state == "pending" and fresh_remaining < 1:
                with tenant_connection(_dsn(), approver.tenant_id) as conn:
                    conn.execute(
                        "UPDATE approval_requests SET status = 'expired', decided_at = now()"
                        " WHERE id = %s::uuid AND status = 'pending'",
                        (str(body.request_id),),
                    )
                raise HTTPException(status_code=409, detail="approval expired")
            if fresh_state == "deciding":
                raise HTTPException(status_code=409, detail="approval is already being decided")
            raise HTTPException(status_code=409, detail=f"approval is already {fresh_state}")
        workflow_id, remaining = claimed

        recorded = existing_decision(
            dsn=_dsn(),
            tenant_id=approver.tenant_id,
            run_id=body.run_id,
            request_id=str(body.request_id),
        )
        if recorded is not None:
            recorded_ref, kept = recorded
            requested = "approved" if body.approved else "denied"
            matches = (
                str(kept.get("decision")) == requested
                and str(kept.get("approver")) == decided_by
                and str(kept.get("run_id")) == body.run_id
                and str(kept.get("tool")) == body.tool
                and str(kept.get("agent_id")) == run_agent
                and str(kept.get("args_hash")) == arguments_hash(body.arguments)
                and str(kept.get("reason_sha256"))
                == hashlib.sha256(body.reason.encode()).hexdigest()
                and kept.get("on_behalf_of") == approver.on_behalf_of
            )
            if not matches:
                set_request_status(
                    dsn=_dsn(),
                    tenant_id=approver.tenant_id,
                    status="pending",
                    request_id=str(body.request_id),
                )
                raise HTTPException(
                    status_code=409,
                    detail="approval already has another decision recorded",
                )
            return (
                workflow_id,
                ApprovalDecision(
                    approved=body.approved,
                    approver=str(kept.get("approver", decided_by)),
                    reason=str(kept.get("reason", reason)),
                    approval_ref=recorded_ref if body.approved else None,
                ),
                recorded_ref,
            )

        redactions = sum(
            1 for finding in reason_report["findings"] if finding["action"] == "redact"
        )
        if redactions:
            # A redaction is a detector decision, so it belongs in the ledger
            # beside the blocks rather than only implicit in a clean reason.
            redacted = AuditLedger(_dsn()).append(
                tenant_id=approver.tenant_id,
                event_type="dlp.event",
                actor_type=approver.actor_type,
                actor_id=decided_by,
                payload={"run_id": body.run_id, "tool": body.tool, **reason_report},
            )
            telemetry.record_span(
                "dlp.event",
                run_id=body.run_id,
                audit_id=redacted.audit_id,
                tool=body.tool,
                surface=str(reason_report.get("surface", "")),
                action=str(reason_report.get("action", "")),
                detector_version=str(reason_report.get("detector_version", "")),
            )

        payload: dict[str, Any] = {
            "run_id": body.run_id,
            "request_id": str(body.request_id),
            "tool": body.tool,
            "agent_id": run_agent,
            "approver": decided_by,
            # Self-describing in the ledger and in a trajectory export: the
            # audit column carries this too, but the event must not need a join.
            "actor_type": approver.actor_type,
            "relation": relation,
            "decision": "approved" if body.approved else "denied",
            "reason": reason,
            "reason_sha256": hashlib.sha256(body.reason.encode()).hexdigest(),
            "reason_chars": len(body.reason),
            "dlp_redactions": redactions,
            "dlp_categories": reason_report["categories"],
            # What is left of the row's deadline, not a fresh TTL: the operator
            # checks `created_at + ttl`, so an approval made late in the window
            # carries the shorter life it actually has (#245).
            "ttl": max(1, int(remaining)),
            "args_hash": arguments_hash(body.arguments),
            "rule_id": "approval.approved" if body.approved else "approval.denied",
        }
        if approver.on_behalf_of is not None:
            payload["on_behalf_of"] = approver.on_behalf_of

        ref = AuditLedger(_dsn()).append(
            tenant_id=approver.tenant_id,
            event_type="approval.decision",
            actor_type=approver.actor_type,
            actor_id=decided_by,
            payload=payload,
        )
        telemetry.record_span(
            "approval.decision",
            run_id=body.run_id,
            audit_id=ref.audit_id,
            tool=body.tool,
            decision="approved" if body.approved else "denied",
            approver=decided_by,
            actor_type=approver.actor_type,
            ttl=max(1, int(remaining)),
            redactions=redactions,
        )

        decision = ApprovalDecision(
            approved=body.approved,
            approver=decided_by,
            reason=reason,
            approval_ref=ref.audit_id if body.approved else None,
        )
        return workflow_id, decision, ref.audit_id

    @app.post("/policy/authorize")
    def policy_authorize(
        body: AuthorizeRequest, principal: Annotated[Principal, Depends(current_principal)]
    ) -> dict[str, Any]:
        decision = authorize(
            AuthorizationRequest(
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                run_id=body.run_id,
                agent_id=body.agent_id,
                tool=body.tool,
            ),
            _checker(),
            PostgresRunStore(_dsn()),
        )
        # Audited before the caller can act on the decision; a ledger failure
        # fails the request rather than returning an unrecorded answer.
        ref = AuditLedger(_dsn()).append(
            tenant_id=principal.tenant_id,
            event_type="policy.decision",
            actor_type="user",
            actor_id=principal.user_id,
            payload={
                "outcome": decision.outcome,
                "rule_id": decision.rule_id,
                "tier": decision.tier,
                "tool": body.tool,
                "agent_id": body.agent_id,
                "run_id": body.run_id,
            },
        )
        return {
            "outcome": decision.outcome,
            "rule_id": decision.rule_id,
            "reason": decision.reason,
            "tier": decision.tier,
            "audit_id": ref.audit_id,
            "audit": {
                "tenant_id": principal.tenant_id,
                "user_id": principal.user_id,
                "run_id": body.run_id,
                "agent_id": body.agent_id,
                "tool": body.tool,
            },
        }

    return app
