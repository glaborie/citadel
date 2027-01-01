"""One model step, as an activity: the only place a workflow spends money.

The workflow owns sequencing - how many steps, when to delegate a tool call - and
this activity owns a single completion plus the controls around it: pack
provenance, a DLP gate on the task before anything leaves the process, a gate on
the reply before it enters context, and an audit event that carries the cost even
when the gateway refuses to report one.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Final

from temporalio import activity

from citadel import dlp, metrics
from citadel.audit import AuditLedger
from citadel.cache import AnswerCache, CacheHit, CacheKey, CacheUnavailable
from citadel.entitlements import Entitlements
from citadel.env import optional_secret
from citadel.model import (
    ModelUnavailable,
    OmniRouteClient,
    Reply,
    contains_tool_markup,
    conversation_text,
)
from citadel.model_routing import ModelDecision, Seams, TierError, choose_model, load_tiers
from citadel.plans import Plan, PlanError, parse_plan
from citadel.policy.version import (
    PinnedModel,
    VersionUnavailable,
    authorization_model_id,
    pinned_model,
    policy_version,
    tool_context_version,
)
from citadel.prompts import Prompt, assemble
from citadel.retrieval.errors import QueryRefused
from citadel.telemetry import record_span
from citadel.workflows.payloads import (
    GateRequest as GateRequest,
)
from citadel.workflows.payloads import (
    GateResult as GateResult,
)
from citadel.workflows.payloads import (
    ModelRouteRequest as ModelRouteRequest,
)
from citadel.workflows.payloads import (
    ModelRouteResult as ModelRouteResult,
)
from citadel.workflows.payloads import (
    ModelStepRequest as ModelStepRequest,
)
from citadel.workflows.payloads import (
    ModelStepResult as ModelStepResult,
)
from citadel.workflows.payloads import (
    PlanRequest as PlanRequest,
)
from citadel.workflows.payloads import (
    PlanResult as PlanResult,
)
from citadel.workflows.payloads import (
    SynthesisRequest as SynthesisRequest,
)
from citadel.workflows.payloads import (
    SynthesisResult as SynthesisResult,
)

DLP_URL = os.environ.get("CITADEL_DLP_URL", "http://presidio:3000")
DEFAULT_ALIAS = os.environ.get("CITADEL_MODEL", "openrouter/deepseek/deepseek-v4.1-flash-1017")
# The one pack that decomposes instead of acting; it has no worker and no tools.
PLANNER_AGENT: Final = "planner"
# The same versioned pack answers the gate and the synthesis. Two references, one
# hash-pinned artefact: a gate and a summary are planning work, not specialist work.
GATE_REFERENCE: Final = "references/gate.md"
SYNTHESIS_REFERENCE: Final = "references/synthesis.md"
MAX_GATE_REASON: Final = 200

ClientFactory = Callable[[str], Any]


def _client(alias: str) -> OmniRouteClient:
    return OmniRouteClient(
        base_url=os.environ.get("OMNIROUTE_URL", "http://omniroute:20128/v1"),
        api_key=optional_secret("OMNIROUTE_API_KEY"),
        analyzer_url=DLP_URL,
        alias=alias,
    )


def _alias(request: ModelStepRequest) -> str:
    return request.model_alias or DEFAULT_ALIAS


def _cache_key(request: ModelStepRequest, prompt: Prompt, pin: PinnedModel) -> CacheKey:
    """One key from one set of run facts, named by the model the pin expects.

    The key never names the alias: a partition built from a routing combo could
    be shared by every model the router might choose (ADR-030 decision 3).
    """
    # The same rule the retrieval activity applies, so the filter and the
    # partition describe one entitlement set.
    entitlements = Entitlements.for_run(request.entitlements, request.tenant_id)
    return CacheKey(
        tenant_id=request.tenant_id,
        entitlement_hash=entitlements.filter_set_hash,
        agent_id=request.agent_id,
        prompt_pack_version=prompt.pack_id,
        model_version=pin.reports,
        model_alias=pin.alias,
        tool_context_version=tool_context_version(),
        policy_version=policy_version(),
        authorization_model_id=authorization_model_id(),
    )


def _key_miss(pin: PinnedModel, prompt_digest: str, exc: Exception) -> dict[str, Any]:
    """What a key-path read failure records: bounded, no credential, no text."""
    return {
        "alias": pin.alias,
        "prompt_digest": prompt_digest,
        "reason": f"{type(exc).__name__}: {exc}"[:200],
    }


def _cache_payload(
    request: ModelStepRequest, decision: str, facts: dict[str, Any]
) -> dict[str, Any]:
    """The complete `cache.lookup` payload, with the schema's fields defaulted."""
    return {
        "run_id": request.run_id,
        "decision": decision,
        "alias": _alias(request),
        "model": "",
        "expected": "",
        "partition_key": "",
        "prompt_digest": "",
        "score": 0.0,
        **facts,
    }


def _cache_metric(decision: str) -> None:
    metrics.cache_lookup(decision)


def _model_metric(outcome: str, usage: Any | None = None) -> None:
    metrics.model_call(outcome)
    if usage is not None:
        metrics.model_usage(
            prompt_tokens=usage.prompt_tokens,
            completion_tokens=usage.completion_tokens,
            cost_usd=usage.cost_usd,
            cost_source=usage.cost_source,
        )


def _repair_message(rule_id: str, tools: Sequence[Mapping[str, Any]]) -> str:
    """The one bounded repair ask: name the refusal and every offered tool."""
    offered = []
    for tool in tools:
        if not isinstance(tool, Mapping):
            continue
        nested = tool.get("function")
        function: Mapping[str, Any] = nested if isinstance(nested, Mapping) else tool
        name = str(function.get("name", ""))
        description = str(function.get("description", ""))
        if name:
            offered.append(f"{name}: {description}" if description else name)
    manifest = "; ".join(offered) or "(no tools are offered)"
    return (
        f"platform: the previous reply was refused as {rule_id}. "
        f"This pack must act with a tool; call exactly one tool now. Offered tools: {manifest}"
    )


def _messages(request: ModelStepRequest, system: str) -> list[dict[str, Any]]:
    """The pack's instructions, the task, then whatever the run has already seen."""
    turns: list[dict[str, Any]] = [
        {"role": "system", "content": system},
        {"role": "user", "content": request.task},
    ]
    turns.extend(request.history)
    return turns


class ModelActivities:
    def __init__(
        self,
        *,
        dsn: str,
        audit: AuditLedger,
        client_factory: ClientFactory | None = None,
        analyzer: Any = None,
        cache: AnswerCache | None = None,
    ) -> None:
        self._dsn = dsn
        self._audit = audit
        self._client_factory = client_factory or _client
        self._analyzer = analyzer
        self._cache = cache

    def _gate(self, text: str, *, surface: str) -> tuple[str, dict[str, Any] | None]:
        """Returns the text to serve and the refusal report, None when it may proceed.

        `dlp.gate` redacts on the way through (#351): its first element is the
        only form of the text a caller may serve, record or cache.
        """
        try:
            safe, report = dlp.gate(
                text, surface=surface, analyzer_url=DLP_URL, opener=self._analyzer
            )
        except dlp.DlpBlocked as exc:
            return "", dict(exc.report)
        return safe, None

    def _record(self, request: ModelStepRequest, payload: dict[str, Any]) -> Any:
        # The trajectory schema requires the provenance fields on every
        # `model.call`, refusals included: a run that spent nothing still has to
        # say which prompt was attempted. Call sites override what they know.
        body: dict[str, Any] = {
            "alias": _alias(request),
            "provider": "omniroute",
            "tokens": 0,
            "cost": None,
            "latency": 0,
            "input_hash": _hash({"task": request.task, "history": request.history}),
            "output_hash": "",
            **payload,
        }
        return self._audit.append(
            tenant_id=request.tenant_id,
            event_type="model.call",
            actor_type="agent",
            actor_id=request.agent_id,
            payload={"run_id": request.run_id, **body},
        )

    def _refuse(
        self, request: ModelStepRequest, *, status: str, rule_id: str, detail: str
    ) -> ModelStepResult:
        self._record(request, {"status": status, "rule_id": rule_id, "detail": detail[:200]})
        return ModelStepResult(status=status, rule_id=rule_id, detail=detail)

    def _cache_key_for_call(
        self,
        request: ModelStepRequest,
        prompt: Prompt,
        pin: PinnedModel | None,
        *,
        prompt_digest: str,
    ) -> CacheKey | None:
        """The key, or None with the reason recorded.

        Only a first-step answer may be cached; an uncacheable alias is recorded.
        """
        if request.history or self._cache is None or prompt.requires_tool:
            return None
        if pin is None:
            self._record_cache(
                request, "uncacheable_alias", alias=_alias(request), prompt_digest=prompt_digest
            )
            return None
        try:
            return _cache_key(request, prompt, pin)
        except (CacheUnavailable, OSError, QueryRefused, ValueError, VersionUnavailable) as exc:
            # A key that cannot be built is a miss, never a failed step.
            self._record_cache(request, "key_unavailable", **_key_miss(pin, prompt_digest, exc))
            return None

    def _record_cache(self, request: ModelStepRequest, decision: str, **facts: Any) -> None:
        """Every cache event carries the trajectory schema's fields, defaults included.

        Without the defaults a miss is complete in the ledger but incomplete to the
        exporter, which then refuses the whole sampled run.
        """
        _cache_metric(decision)
        self._audit.append(
            tenant_id=request.tenant_id,
            event_type="cache.lookup",
            actor_type="agent",
            actor_id=request.agent_id,
            payload=_cache_payload(request, decision, facts),
        )

    def _cached(
        self,
        request: ModelStepRequest,
        prompt: Prompt,
        prompt_digest: str,
        cache_key: CacheKey,
    ) -> ModelStepResult | None:
        """The cached answer, or None after recording why the lookup missed."""
        if self._cache is None:
            return None
        hit = self._cache.lookup(cache_key, prompt_digest=prompt_digest, task=request.task)
        if hit is None:
            self._record_cache(
                request,
                "miss",
                partition_key=cache_key.partition(),
                prompt_digest=prompt_digest,
                score=0.0,
                model="",
            )
            return None
        self._record_hit(request, hit)
        return self._from_cache(request, hit, prompt)

    def _record_hit(self, request: ModelStepRequest, hit: CacheHit) -> None:
        self._record_cache(
            request,
            hit.match,
            alias=hit.model_alias,
            partition_key=hit.partition_key,
            prompt_digest=hit.prompt_digest,
            score=round(hit.score, 6),
            model=hit.model,
        )

    def _from_cache(
        self, request: ModelStepRequest, hit: CacheHit, prompt: Prompt
    ) -> ModelStepResult:
        # Re-gate on serve: the entry passed when it was stored, but the table is
        # writable by the app role, so a poisoned row must not skip the detector.
        safe, blocked = self._gate(hit.answer, surface="output")
        if blocked is not None:
            return self._refuse_cached(request, blocked, prompt)
        return ModelStepResult(
            status="answered",
            rule_id="cache.hit",
            detail=f"{hit.match} hit score={hit.score:.3f}",
            content=safe,
            prompt_digest=prompt.digest,
            prompt_pack=prompt.pack_id,
            # A hit spent nothing, and that is known: `Usage.zero()` semantics,
            # not "unreported".
            cost_usd=0.0,
            cost_source="reported",
        )

    def _refuse_cached(
        self, request: ModelStepRequest, blocked: dict[str, Any], prompt: Prompt
    ) -> ModelStepResult:
        self._record(
            request,
            {"status": "dlp_blocked", "surface": "output", "source": "cache", **blocked},
        )
        return ModelStepResult(
            status="dlp_blocked",
            rule_id="dlp.blocked",
            detail="the cached reply was refused at the output surface",
            prompt_digest=prompt.digest,
            prompt_pack=prompt.pack_id,
        )

    def _store_cache(
        self, cache_key: CacheKey | None, *, prompt_digest: str, task: str, answer: str
    ) -> None:
        if cache_key is None or self._cache is None:
            return
        self._cache.store(cache_key, prompt_digest=prompt_digest, task=task, answer=answer)

    @activity.defn
    def next_step(self, request: ModelStepRequest) -> ModelStepResult:
        try:
            prompt = assemble(request.agent_id, request.task)
        except Exception as exc:  # noqa: BLE001 - an unverifiable pack is a refusal
            return self._refuse(
                request,
                status="refused",
                rule_id="pack.unavailable",
                detail=f"prompt pack could not be loaded: {exc}",
            )

        if request.pack_version and request.pack_version != prompt.pack_id:
            # A run names the pack it was approved against. Silently using a newer
            # one would make the trajectory's provenance a guess.
            return self._refuse(
                request,
                status="refused",
                rule_id="pack.version_mismatch",
                detail=f"run names {request.pack_version}, disk has {prompt.pack_id}",
            )

        alias = _alias(request)
        # The pin decides whether this call may be cached and which concrete id
        # it sends; an alias on its own names no model the gateway will confirm.
        pin = pinned_model(alias)
        messages = _messages(request, prompt.system)
        if request.repair_rule:
            repair = _repair_message(request.repair_rule, prompt.tools)
            messages.append({"role": "user", "content": repair})
        prompt_digest = _hash(messages)
        checked = max(0, min(request.gated_messages, len(messages)))
        if checked < len(messages):
            _, blocked = self._gate(conversation_text(messages[checked:]), surface="input")
            if blocked is not None:
                self._record(request, {"status": "dlp_blocked", "surface": "input", **blocked})
                return ModelStepResult(
                    status="dlp_blocked",
                    rule_id="dlp.blocked",
                    detail="the detector refused new context before any request left the process",
                    prompt_digest=prompt_digest,
                    prompt_pack=prompt.pack_id,
                )
        cache_key = self._cache_key_for_call(request, prompt, pin, prompt_digest=prompt_digest)
        if cache_key is not None:
            cached = self._cached(request, prompt, prompt_digest, cache_key)
            if cached is not None:
                return cached
        # A pinned alias sends the concrete id, not the alias: a call that sends
        # A routing combo can never prove which model wrote the text.
        client = self._client_factory(pin.request if pin is not None else alias)
        try:
            reply = client.complete(
                messages=messages, tools=prompt.tools, dlp_checked=len(messages)
            )
        except dlp.DlpBlocked as exc:
            _model_metric("dlp_blocked")
            # `complete` re-gates the whole conversation, so a tool observation
            # that passed on arrival can still block here. That is a refusal to
            # this step, not an activity failure that kills the run.
            self._record(
                request,
                {"status": "dlp_blocked", "rule_id": "dlp.blocked", **dict(exc.report)},
            )
            return ModelStepResult(
                status="dlp_blocked",
                rule_id="dlp.blocked",
                detail="the detector refused the conversation before any request left the process",
                prompt_digest=prompt.digest,
                prompt_pack=prompt.pack_id,
            )
        except ModelUnavailable as exc:
            _model_metric("unavailable")
            return self._refuse(
                request,
                status="unavailable",
                rule_id="model.unavailable",
                detail=f"the gateway did not answer: {exc}",
            )

        _model_metric("ok", reply.usage)
        if pin is not None and reply.model != pin.reports:
            # The pin is authority and the gateway is evidence. A disagreement is
            # still answered to this run, but no row may claim its provenance.
            self._record_cache(
                request,
                "provenance_mismatch",
                alias=alias,
                expected=pin.reports,
                partition_key=cache_key.partition() if cache_key is not None else "",
                prompt_digest=prompt_digest,
                model=reply.model,
            )
            cache_key = None
        safe, blocked = self._gate(reply.content, surface="output")
        if blocked is not None:
            self._record(
                request,
                {
                    "status": "dlp_blocked",
                    "surface": "output",
                    "model": reply.model,
                    "cost_usd": reply.usage.cost_usd,
                    "cost_source": reply.usage.cost_source,
                    **blocked,
                },
            )
            return ModelStepResult(
                status="dlp_blocked",
                rule_id="dlp.blocked",
                detail="the reply was refused at the output surface and never entered context",
                prompt_digest=prompt.digest,
                prompt_pack=prompt.pack_id,
            )

        # The gate redacts in place (#351): what is served, hashed and cached below
        # must be the safe form, never the string the gateway returned.
        reply = replace(reply, content=safe)
        tool = reply.tools[0] if reply.tools else None
        # An upstream that does not translate the pack's tools answers in prose
        # with its native markup. Treating that as an answer ends the run having
        # done nothing and puts the markup in front of a reader.
        markup = tool is None and contains_tool_markup(reply.content)
        if markup:
            status, rule_id = "refused", "model.tool_markup"
            detail = "the reply carried tool-call markup in content instead of tool_calls"
        elif tool is not None:
            status, rule_id = "tool_requested", "model.tool_requested"
            detail = f"{reply.model} answered in {reply.latency_ms} ms"
        elif prompt.requires_tool and (not request.history or request.repair_rule):
            # The pack says its tasks are done by acting, and this reply acted on
            # nothing: with no history there is no tool result behind it, so the
            # text is a plan. "Pending is not passing", and neither is narrating.
            status, rule_id = "refused", "model.no_tool_call"
            detail = "the pack requires a tool call; this reply asked for none"
        else:
            status, rule_id = "answered", "model.answered"
            detail = f"{reply.model} answered in {reply.latency_ms} ms"
        ref = self._record(
            request,
            {
                "status": status,
                "rule_id": rule_id,
                "model": reply.model,
                "input_hash": _hash(messages),
                "output_hash": _hash(
                    {
                        "content": reply.content,
                        "tools": [
                            {"name": call.name, "arguments": call.arguments} for call in reply.tools
                        ],
                    }
                ),
                "tokens": reply.usage.total,
                "cost": reply.usage.cost_usd,
                "latency": reply.latency_ms,
                "prompt_pack": prompt.pack_id,
                "prompt_digest": prompt.digest,
                "prompt_tokens": reply.usage.prompt_tokens,
                "completion_tokens": reply.usage.completion_tokens,
                "cached_tokens": reply.usage.cached_tokens,
                "cost_usd": reply.usage.cost_usd,
                "cost_source": reply.usage.cost_source,
                "requested_tool": tool.name if tool is not None else "",
            },
        )
        # `answered` already excludes a tool request and markup, and the output
        # gate above refused a blocked answer. Only DLP-passed text reaches here.
        if status == "answered" and reply.content:
            self._store_cache(
                cache_key,
                prompt_digest=prompt_digest,
                task=request.task,
                answer=reply.content,
            )
        record_span(
            "model.call",
            run_id=request.run_id,
            audit_id=getattr(ref, "audit_id", ""),
            model=reply.model,
            prompt_tokens=reply.usage.prompt_tokens,
            completion_tokens=reply.usage.completion_tokens,
            cached_tokens=reply.usage.cached_tokens,
            cost_usd=reply.usage.cost_usd if reply.usage.cost_usd is not None else -1.0,
            cost_source=reply.usage.cost_source,
            prompt_pack=prompt.pack_id,
        )
        return ModelStepResult(
            status=status,
            rule_id=rule_id,
            detail=detail,
            content="" if status == "refused" else reply.content,
            tool=tool.name if tool is not None else "",
            arguments=dict(tool.arguments) if tool is not None else {},
            prompt_digest=prompt.digest,
            prompt_pack=prompt.pack_id,
            prompt_tokens=reply.usage.prompt_tokens,
            completion_tokens=reply.usage.completion_tokens,
            cost_usd=reply.usage.cost_usd,
            cost_source=reply.usage.cost_source,
        )

    def _plan_refusal(self, step: ModelStepRequest, refusal: _PlanRefusal) -> PlanResult:
        """Record the refusal on the model call, the plan event and the trace."""
        self._record_plan_refusal(step, refusal)
        return self._plan_refusal_result(refusal)

    def _record_plan_refusal(self, step: ModelStepRequest, refusal: _PlanRefusal) -> None:
        self._record(step, _refusal_call_payload(refusal))
        self._plan_rejected(step, refusal)

    def _plan_rejected(self, step: ModelStepRequest, refusal: _PlanRefusal) -> None:
        # The reply's text is never stored: the reason is a rule id and the
        # detail is bounded, for the same reason the run keeps only the task hash.
        pack = refusal.prompt.pack_id if refusal.prompt is not None else ""
        rejected = self._audit.append(
            tenant_id=step.tenant_id,
            event_type="plan.rejected",
            actor_type="agent",
            actor_id=PLANNER_AGENT,
            payload={
                "run_id": step.run_id,
                "planner_pack": pack,
                "prompt_digest": refusal.prompt_digest,
                "reason": refusal.rule_id[:100],
            },
        )
        record_span(
            "plan.rejected",
            run_id=step.run_id,
            audit_id=getattr(rejected, "audit_id", ""),
            planner_pack=pack,
            reason=refusal.rule_id,
        )

    def _plan_refusal_result(self, refusal: _PlanRefusal) -> PlanResult:
        reply = refusal.reply
        return PlanResult(
            status=refusal.status,
            rule_id=refusal.rule_id,
            detail=refusal.detail[:200],
            prompt_pack=refusal.prompt.pack_id if refusal.prompt is not None else "",
            prompt_digest=refusal.prompt_digest,
            prompt_tokens=reply.usage.prompt_tokens if reply is not None else 0,
            completion_tokens=reply.usage.completion_tokens if reply is not None else 0,
            cost_usd=reply.usage.cost_usd if reply is not None else None,
            cost_source=reply.usage.cost_source if reply is not None else "unreported",
        )

    def _planner_prompt(self, step: ModelStepRequest, task: str) -> Prompt:
        try:
            return assemble(PLANNER_AGENT, task)
        except Exception as exc:  # noqa: BLE001 - an unverifiable pack is a refusal
            raise _PlanRefused(
                self._plan_refusal(
                    step,
                    _PlanRefusal(
                        status="refused",
                        rule_id="planner.unavailable",
                        detail=f"prompt pack could not be loaded: {exc}",
                    ),
                )
            ) from exc

    def _plan_inputs(self, step: ModelStepRequest, request: PlanRequest) -> tuple[Prompt, str]:
        """The pack and the DLP-safe task, or a refusal raised before any call."""
        prompt = self._planner_prompt(step, request.task)
        safe_task, blocked = self._gate(request.task, surface="input")
        if blocked is not None:
            raise _PlanRefused(
                self._plan_refusal(
                    step,
                    _PlanRefusal(
                        status="dlp_blocked",
                        rule_id="dlp.blocked",
                        detail="the detector refused the task before any request left the process",
                        prompt=prompt,
                    ),
                )
            )
        return prompt, safe_task

    def _plan_call(
        self,
        step: ModelStepRequest,
        messages: list[dict[str, Any]],
        prompt: Prompt,
        prompt_digest: str,
    ) -> Reply:
        """One gateway call, or a refusal raised with its own recorded event."""
        alias = _alias(step)
        pin = pinned_model(alias)
        client = self._client_factory(pin.request if pin is not None else alias)
        try:
            return client.complete(messages=messages, tools=prompt.tools)
        except dlp.DlpBlocked as exc:
            raise self._plan_dlp_refused(step, prompt, prompt_digest, exc) from exc
        except ModelUnavailable as exc:
            raise self._plan_unavailable(step, prompt, prompt_digest, exc) from exc

    def _plan_dlp_refused(
        self, step: ModelStepRequest, prompt: Prompt, prompt_digest: str, exc: dlp.DlpBlocked
    ) -> _PlanRefused:
        _model_metric("dlp_blocked")
        self._record(step, {"status": "dlp_blocked", "rule_id": "dlp.blocked", **dict(exc.report)})
        return _PlanRefused(
            PlanResult(
                status="dlp_blocked",
                rule_id="dlp.blocked",
                detail="the detector refused the conversation before it left the process",
                prompt_pack=prompt.pack_id,
                prompt_digest=prompt_digest,
            )
        )

    def _plan_unavailable(
        self, step: ModelStepRequest, prompt: Prompt, prompt_digest: str, exc: ModelUnavailable
    ) -> _PlanRefused:
        _model_metric("unavailable")
        return _PlanRefused(
            self._plan_refusal(
                step,
                _PlanRefusal(
                    status="unavailable",
                    rule_id="model.unavailable",
                    detail=f"the gateway did not answer: {exc}",
                    prompt=prompt,
                    prompt_digest=prompt_digest,
                ),
            )
        )

    def _plan_output_blocked(self, created: _PlanCreated, blocked: dict[str, Any]) -> PlanResult:
        self._record(
            created.step,
            {
                "status": "dlp_blocked",
                "rule_id": "dlp.blocked",
                "surface": "output",
                **blocked,
            },
        )
        return PlanResult(
            status="dlp_blocked",
            rule_id="dlp.blocked",
            detail="the reply was refused at the output surface",
            prompt_pack=created.prompt.pack_id,
            prompt_digest=created.prompt_digest,
        )

    def _plan_gated(self, created: _PlanCreated, reply: Reply) -> str:
        safe, blocked = self._gate(reply.content, surface="output")
        if blocked is not None:
            raise _PlanRefused(self._plan_output_blocked(created, blocked))
        return safe

    def _plan_tool_refusal(
        self, step: ModelStepRequest, created: _PlanCreated, reply: Reply
    ) -> _PlanRefused:
        return _PlanRefused(
            self._plan_refusal(
                step,
                _PlanRefusal(
                    status="refused",
                    rule_id="model.tool_markup",
                    detail="the planner has no tools; a tool call is not a plan",
                    prompt=created.prompt,
                    reply=reply,
                    prompt_digest=created.prompt_digest,
                ),
            )
        )

    def _plan_invalid(
        self, step: ModelStepRequest, created: _PlanCreated, reply: Reply, error: PlanError
    ) -> _PlanRefused:
        return _PlanRefused(
            self._plan_refusal(
                step,
                _PlanRefusal(
                    status="rejected",
                    rule_id=error.code,
                    detail=str(error),
                    prompt=created.prompt,
                    reply=reply,
                    prompt_digest=created.prompt_digest,
                ),
            )
        )

    def _plan_parsed(
        self, step: ModelStepRequest, created: _PlanCreated, reply: Reply, safe: str
    ) -> Plan:
        if reply.tools:
            raise self._plan_tool_refusal(step, created, reply)
        try:
            return parse_plan(safe, candidates=created.candidates)
        except PlanError as exc:
            raise self._plan_invalid(step, created, reply, exc) from exc

    def _plan_finish(
        self,
        step: ModelStepRequest,
        reply: Reply,
        prompt: Prompt,
        prompt_digest: str,
        candidates: frozenset[str],
    ) -> PlanResult:
        created = _PlanCreated(
            step=step, prompt=prompt, prompt_digest=prompt_digest, candidates=candidates
        )
        try:
            safe = self._plan_gated(created, reply)
            plan = self._plan_parsed(step, created, reply, safe)
        except _PlanRefused as refused:
            return refused.result
        # The gate redacts in place: what is recorded and returned must be the
        # safe form, never the string the gateway returned.
        reply = replace(reply, content=safe)
        self._record_plan_created(created, plan, reply)
        return _plan_success(created, plan, reply)

    def _record_plan_created(self, created: _PlanCreated, plan: Plan, reply: Reply) -> None:
        self._record(created.step, _plan_call_payload(created, reply))
        event = self._audit.append(
            tenant_id=created.step.tenant_id,
            event_type="plan.created",
            actor_type="agent",
            actor_id=PLANNER_AGENT,
            payload=_plan_created_payload(created, plan),
        )
        record_span(
            "plan.created",
            run_id=created.step.run_id,
            audit_id=getattr(event, "audit_id", ""),
            planner_pack=created.prompt.pack_id,
            plan_digest=plan.digest,
            nodes=len(plan.nodes),
        )

    @activity.defn
    def plan_task(self, request: PlanRequest) -> PlanResult:
        """Decompose one request into candidate nodes; never execute one.

        The reply is parsed, validated against the candidate set and recorded as
        data. An unusable plan is a rejection the workflow can fall back from,
        not an activity failure: a failed plan must not cost the operator the
        answer (ADR-032 decision 5).
        """
        step = _plan_step(request)
        try:
            prompt, safe_task = self._plan_inputs(step, request)
            messages = _plan_messages(prompt, safe_task, request.candidates)
            prompt_digest = _hash(messages)
            reply = self._plan_call(step, messages, prompt, prompt_digest)
        except _PlanRefused as refused:
            return refused.result
        return self._plan_finish(step, reply, prompt, prompt_digest, frozenset(request.candidates))

    def _call(
        self, step: ModelStepRequest, messages: list[dict[str, Any]], prompt: Prompt
    ) -> Reply:
        alias = _alias(step)
        pin = pinned_model(alias)
        client = self._client_factory(pin.request if pin is not None else alias)
        return client.complete(messages=messages, tools=prompt.tools)

    def _pack_call(
        self,
        step: ModelStepRequest,
        prompt: Prompt,
        messages: list[dict[str, Any]],
        prompt_digest: str,
    ) -> tuple[Reply | None, str, str, str]:
        """One tool-less call: (reply, '', '', '') or (None, status, rule, detail)."""
        try:
            return self._call(step, messages, prompt), "", "", ""
        except dlp.DlpBlocked as exc:
            _model_metric("dlp_blocked")
            self._record(
                step, {"status": "dlp_blocked", "rule_id": "dlp.blocked", **dict(exc.report)}
            )
            return (
                None,
                "dlp_blocked",
                "dlp.blocked",
                "the detector refused the conversation before it left the process",
            )
        except ModelUnavailable as exc:
            _model_metric("unavailable")
            self._record(
                step,
                {
                    "status": "unavailable",
                    "rule_id": "model.unavailable",
                    "detail": f"the gateway did not answer: {exc}"[:200],
                    "prompt_pack": prompt.pack_id,
                    "prompt_digest": prompt_digest,
                },
            )
            return None, "unavailable", "model.unavailable", f"the gateway did not answer: {exc}"

    def _structured_prompt(self, task: str, reference: str) -> Prompt:
        return assemble(PLANNER_AGENT, task, references=[reference])

    def _record_gate(self, step: ModelStepRequest, node_id: str, decision: str, reason: str) -> str:
        """The gate decision and its bounded, record-gated reason (ADR-032)."""
        safe, blocked = self._gate(reason, surface="record")
        text = ("the gate's reason was refused by the detector" if blocked is not None else safe)[
            :MAX_GATE_REASON
        ]
        event = self._audit.append(
            tenant_id=step.tenant_id,
            event_type="plan.gate",
            actor_type="agent",
            actor_id=PLANNER_AGENT,
            payload={
                "run_id": step.run_id,
                "node_id": node_id,
                "decision": decision,
                "reason": text,
            },
        )
        record_span(
            "plan.gate",
            run_id=step.run_id,
            audit_id=getattr(event, "audit_id", ""),
            node_id=node_id,
            decision=decision,
        )
        return text

    def _gate_failed(
        self,
        step: ModelStepRequest,
        node_id: str,
        rule_id: str,
        detail: str,
        *,
        prompt: Prompt | None = None,
        prompt_digest: str = "",
    ) -> GateResult:
        """A gate that cannot decide is a `skip`: an unread condition never runs a node."""
        reason = self._record_gate(step, node_id, "skip", detail)
        return GateResult(
            status="skip",
            rule_id=rule_id,
            detail=reason,
            prompt_pack=prompt.pack_id if prompt is not None else "",
            prompt_digest=prompt_digest,
        )

    @activity.defn
    def gate_node(self, request: GateRequest) -> GateResult:
        """Judge a conditional node against its dependencies: run or skip, with a reason."""
        step = ModelStepRequest(
            run_id=request.run_id,
            tenant_id=request.tenant_id,
            user_id=request.user_id,
            agent_id=PLANNER_AGENT,
            task=request.condition,
            model_alias=request.model_alias,
        )
        body = _gate_body(request)
        try:
            prompt = self._structured_prompt(body, GATE_REFERENCE)
        except Exception as exc:  # noqa: BLE001 - an unverifiable pack is a refusal
            return self._gate_failed(
                step,
                request.node_id,
                "planner.unavailable",
                f"prompt pack could not be loaded: {exc}",
            )
        safe, blocked = self._gate(body, surface="input")
        if blocked is not None:
            return self._gate_failed(
                step,
                request.node_id,
                "dlp.blocked",
                "the detector refused the gate's input",
                prompt=prompt,
            )
        messages = [
            {"role": "system", "content": prompt.system},
            {"role": "user", "content": safe},
        ]
        prompt_digest = _hash(messages)
        reply, status, rule_id, detail = self._pack_call(step, prompt, messages, prompt_digest)
        if reply is None:
            return self._gate_failed(
                step,
                request.node_id,
                rule_id,
                detail,
                prompt=prompt,
                prompt_digest=prompt_digest,
            )
        _model_metric("ok", reply.usage)
        safe_reply, blocked = self._gate(reply.content, surface="output")
        if blocked is not None:
            self._record(
                step,
                {"status": "dlp_blocked", "rule_id": "dlp.blocked", "surface": "output", **blocked},
            )
            return self._gate_failed(
                step,
                request.node_id,
                "dlp.blocked",
                "the gate's reply was refused at the output surface",
                prompt=prompt,
                prompt_digest=prompt_digest,
            )
        decision, reason = _gate_decision(safe_reply)
        text = self._record_gate(step, request.node_id, decision, reason)
        self._record(step, _call_payload("plan.gate", prompt, prompt_digest, reply))
        return GateResult(
            status=decision,
            rule_id=f"plan.gate.{decision}",
            detail=text,
            prompt_pack=prompt.pack_id,
            prompt_digest=prompt_digest,
            prompt_tokens=reply.usage.prompt_tokens,
            completion_tokens=reply.usage.completion_tokens,
            cost_usd=reply.usage.cost_usd,
            cost_source=reply.usage.cost_source,
        )

    @activity.defn
    def synthesise(self, request: SynthesisRequest) -> SynthesisResult:
        """The operator-facing answer: node answers, gate reasons and artefacts, once."""
        step = ModelStepRequest(
            run_id=request.run_id,
            tenant_id=request.tenant_id,
            user_id=request.user_id,
            agent_id=PLANNER_AGENT,
            task=request.task,
            model_alias=request.model_alias,
        )
        body = _synthesis_body(request)
        try:
            prompt = self._structured_prompt(body, SYNTHESIS_REFERENCE)
        except Exception as exc:  # noqa: BLE001 - an unverifiable pack is a refusal
            return SynthesisResult(
                status="refused",
                rule_id="planner.unavailable",
                detail=f"prompt pack could not be loaded: {exc}"[:200],
            )
        safe, blocked = self._gate(body, surface="input")
        if blocked is not None:
            return SynthesisResult(
                status="dlp_blocked",
                rule_id="dlp.blocked",
                detail="the detector refused the synthesis input",
                prompt_pack=prompt.pack_id,
            )
        messages = [
            {"role": "system", "content": prompt.system},
            {"role": "user", "content": safe},
        ]
        prompt_digest = _hash(messages)
        reply, status, rule_id, detail = self._pack_call(step, prompt, messages, prompt_digest)
        if reply is None:
            return SynthesisResult(
                status=status,
                rule_id=rule_id,
                detail=detail[:200],
                prompt_pack=prompt.pack_id,
                prompt_digest=prompt_digest,
            )
        _model_metric("ok", reply.usage)
        answer, blocked = self._gate(reply.content, surface="output")
        if blocked is not None:
            self._record(
                step,
                {"status": "dlp_blocked", "rule_id": "dlp.blocked", "surface": "output", **blocked},
            )
            return SynthesisResult(
                status="dlp_blocked",
                rule_id="dlp.blocked",
                detail="the synthesis was refused at the output surface",
                prompt_pack=prompt.pack_id,
                prompt_digest=prompt_digest,
                prompt_tokens=reply.usage.prompt_tokens,
                completion_tokens=reply.usage.completion_tokens,
                cost_usd=reply.usage.cost_usd,
                cost_source=reply.usage.cost_source,
            )
        self._record(step, _call_payload("answered", prompt, prompt_digest, reply))
        return SynthesisResult(
            status="answered",
            rule_id="model.answered",
            detail=f"{reply.model} answered in {reply.latency_ms} ms",
            answer=answer,
            prompt_pack=prompt.pack_id,
            prompt_digest=prompt_digest,
            prompt_tokens=reply.usage.prompt_tokens,
            completion_tokens=reply.usage.completion_tokens,
            cost_usd=reply.usage.cost_usd,
            cost_source=reply.usage.cost_source,
        )


class RouteActivities:
    """The one tier decision per run: nothing here calls the model."""

    def __init__(self, *, audit: AuditLedger, embedder: Any = None, analyzer: Any = None) -> None:
        self._audit = audit
        self._embedder = embedder
        self._analyzer = analyzer

    def _record(self, request: ModelRouteRequest, decision: ModelDecision) -> None:
        """The stage, tier, model and reason: a stage-1 match is explainable here."""
        event = self._audit.append(
            tenant_id=request.tenant_id,
            event_type="routing.model_decision",
            actor_type="agent",
            actor_id=request.agent_id,
            payload=_model_decision_payload(request, decision),
        )
        record_span(
            "routing.model_decision",
            run_id=request.run_id,
            audit_id=getattr(event, "audit_id", ""),
            stage=decision.stage,
            model_tier=decision.tier,
            model=decision.model,
        )

    @activity.defn
    def route_model(self, request: ModelRouteRequest) -> ModelRouteResult:
        """One tier decision per run, before the first step spends money.

        A table fault is passed into the decision rather than raised: the run
        keeps the deployment's default model, and the failure is in the ledger.
        """
        failure = ""
        try:
            table = load_tiers()
        except TierError as exc:
            table, failure = None, f"table: {exc}"
        decision = choose_model(
            request.task,
            table=table,
            failure=failure,
            seams=Seams(embedder=self._embedder, opener=self._analyzer),
        )
        self._record(request, decision)
        return ModelRouteResult(
            alias=decision.alias,
            stage=decision.stage,
            tier=decision.tier,
            reason=decision.reason,
        )


@dataclass(frozen=True)
class _PlanRefusal:
    """Why a plan was not produced, in the shape both the ledger and the caller need."""

    status: str
    rule_id: str
    detail: str
    prompt: Prompt | None = None
    reply: Reply | None = None
    prompt_digest: str = ""


@dataclass(frozen=True)
class _PlanCreated:
    """What the successful path records: the call, the prompt and the candidates."""

    step: ModelStepRequest
    prompt: Prompt
    prompt_digest: str
    candidates: frozenset[str]


class _PlanRefused(Exception):
    def __init__(self, result: PlanResult) -> None:
        super().__init__(result.rule_id)
        self.result = result


def _refusal_call_payload(refusal: _PlanRefusal) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    if refusal.reply is not None:
        reply = refusal.reply
        extra = {
            "model": reply.model,
            "tokens": reply.usage.total,
            "cost": reply.usage.cost_usd,
            "latency": reply.latency_ms,
        }
    return {
        "status": refusal.status,
        "rule_id": refusal.rule_id,
        "detail": refusal.detail[:200],
        **extra,
    }


def _plan_step(request: PlanRequest) -> ModelStepRequest:
    return ModelStepRequest(
        run_id=request.run_id,
        tenant_id=request.tenant_id,
        user_id=request.user_id,
        agent_id=PLANNER_AGENT,
        task=request.task,
        model_alias=request.model_alias,
    )


def _plan_messages(prompt: Prompt, task: str, candidates: Sequence[str]) -> list[dict[str, Any]]:
    """The pack's instructions, then the request and the packs it may name."""
    listing = ", ".join(sorted(candidates))
    return [
        {"role": "system", "content": prompt.system},
        {"role": "user", "content": f"Candidates: {listing}\n\nTask:\n{task}"},
    ]


def _gate_body(request: GateRequest) -> str:
    """The request, the condition and only the answers the condition depends on."""
    answers = "\n\n".join(
        f"{answer.get('id', '')} ({answer.get('agent', '')}): {answer.get('answer', '')}"
        for answer in request.answers
    )
    return (
        f"Request:\n{request.task}\n\n"
        f"Condition for node {request.node_id}:\n{request.condition}\n\n"
        f"What its dependencies concluded:\n{answers or '(none)'}"
    )


def _gate_decision(reply: str) -> tuple[str, str]:
    """`run` or `skip` and a reason, or a skip: an unreadable gate never runs a node."""
    try:
        raw = json.loads(reply)
    except json.JSONDecodeError:
        return "skip", "the gate reply was not JSON, so the node was not run"
    if not isinstance(raw, dict) or set(raw) != {"decision", "reason"}:
        return "skip", "the gate reply was not a decision with a reason"
    decision = raw.get("decision")
    reason = raw.get("reason")
    if decision not in {"run", "skip"} or not isinstance(reason, str) or not reason.strip():
        return "skip", "the gate reply did not carry run/skip and a reason"
    return str(decision), reason.strip()


def _synthesis_body(request: SynthesisRequest) -> str:
    """The request, every node's terminal state, and the artefacts they produced."""
    lines = [f"Request:\n{request.task}"]
    for node in request.nodes:
        block = [f"Node {node.get('id', '')} ({node.get('agent', '')}): {node.get('outcome', '')}"]
        if node.get("answer"):
            block.append(str(node["answer"]))
        if node.get("reason"):
            block.append(f"Gate reason: {node['reason']}")
        if node.get("detail"):
            block.append(f"Detail: {node['detail']}")
        lines.append("\n".join(block))
    if request.artefacts:
        lines.append("Artefacts:\n" + "\n".join(request.artefacts))
    return "\n\n".join(lines)


def _model_decision_payload(request: ModelRouteRequest, decision: ModelDecision) -> dict[str, Any]:
    """The event the ledger keeps: no task text, the rule ids prove the stage."""
    return {
        "run_id": request.run_id,
        "stage": decision.stage,
        "model_tier": decision.tier,
        "model_alias": decision.alias,
        "model": decision.model,
        "reports": decision.reports,
        "reason": decision.reason,
        "matched_rule_ids": list(decision.matched_rule_ids),
        "score": round(decision.score, 6),
        "failure": decision.failure,
        "table_sha256": decision.table_sha256,
        "task_sha256": hashlib.sha256(request.task.encode()).hexdigest(),
    }


def _call_payload(status: str, prompt: Prompt, prompt_digest: str, reply: Reply) -> dict[str, Any]:
    return {
        "status": status,
        "rule_id": "model.answered" if status == "answered" else status,
        "model": reply.model,
        "input_hash": prompt_digest,
        "output_hash": _hash(reply.content),
        "tokens": reply.usage.total,
        "cost": reply.usage.cost_usd,
        "latency": reply.latency_ms,
        "prompt_pack": prompt.pack_id,
        "prompt_digest": prompt_digest,
        "prompt_tokens": reply.usage.prompt_tokens,
        "completion_tokens": reply.usage.completion_tokens,
        "cached_tokens": reply.usage.cached_tokens,
        "cost_usd": reply.usage.cost_usd,
        "cost_source": reply.usage.cost_source,
    }


def _plan_call_payload(created: _PlanCreated, reply: Reply) -> dict[str, Any]:
    return {
        "status": "planned",
        "rule_id": "plan.created",
        "model": reply.model,
        "input_hash": created.prompt_digest,
        "output_hash": _hash(reply.content),
        "tokens": reply.usage.total,
        "cost": reply.usage.cost_usd,
        "latency": reply.latency_ms,
        "prompt_pack": created.prompt.pack_id,
        "prompt_digest": created.prompt_digest,
        "prompt_tokens": reply.usage.prompt_tokens,
        "completion_tokens": reply.usage.completion_tokens,
        "cached_tokens": reply.usage.cached_tokens,
        "cost_usd": reply.usage.cost_usd,
        "cost_source": reply.usage.cost_source,
    }


def _plan_created_payload(created: _PlanCreated, plan: Plan) -> dict[str, Any]:
    return {
        "run_id": created.step.run_id,
        "planner_pack": created.prompt.pack_id,
        "prompt_digest": created.prompt_digest,
        "plan_digest": plan.digest,
        "nodes": [
            {
                "id": node.id,
                "agent": node.agent,
                "depends_on": list(node.depends_on),
                "task_sha256": _hash(node.task),
            }
            for node in plan.nodes
        ],
        "candidates": sorted(created.candidates),
    }


def _plan_success(created: _PlanCreated, plan: Plan, reply: Reply) -> PlanResult:
    return PlanResult(
        status="planned",
        rule_id="plan.created",
        detail=f"{len(plan.nodes)} node(s)",
        plan_digest=plan.digest,
        nodes=plan.payload(),
        prompt_pack=created.prompt.pack_id,
        prompt_digest=created.prompt_digest,
        prompt_tokens=reply.usage.prompt_tokens,
        completion_tokens=reply.usage.completion_tokens,
        cost_usd=reply.usage.cost_usd,
        cost_source=reply.usage.cost_source,
    )


def _hash(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"
