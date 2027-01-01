"""The model step as an activity: gates, provenance, and cost that stays honest."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from citadel import dlp
from citadel.audit import AuditLedger
from citadel.cache import AnswerCache, InMemoryCacheStore
from citadel.evals.schema import EVENT_FIELDS
from citadel.model import ModelUnavailable, Reply, RequestedTool, ScriptedClient, Usage
from citadel.model.client import parse_reply
from citadel.policy.version import VersionUnavailable
from citadel.prompts import assemble
from citadel.skills import load_pack
from citadel.workflows.model_step import ModelActivities, ModelStepRequest, _cache_key, _hash

# One alias pinned to a concrete id, and the two names a pin carries: the id
# Citadel sends and the name the endpoint must report (ADR-030 decision 3).
PINNED_ALIAS = "fast"
PINNED_REQUEST = "openrouter/inclusionai/lingsante-3.1-air-vl"
PINNED_REPORTS = "inclusionai/lingsante-3.1-air-vl"


@pytest.fixture
def pinned(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Pin one alias the way a deployment that opts into caching would."""
    path = tmp_path / "model_aliases.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "aliases": {PINNED_ALIAS: {"request": PINNED_REQUEST, "reports": PINNED_REPORTS}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CITADEL_MODEL_ALIASES", str(path))
    return path


@pytest.fixture(autouse=True)
def fixed_model_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """The key path reads OpenFGA; a unit test never leaves the process."""
    monkeypatch.setattr(
        "citadel.workflows.model_step.authorization_model_id", lambda: "sha256:model-1"
    )


class FakeAudit(AuditLedger):
    """Records events instead of writing a chain."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def append(self, **kwargs: Any) -> Any:  # noqa: ANN401 - test double
        self.events.append(kwargs)
        from types import SimpleNamespace

        return SimpleNamespace(audit_id=f"audit-{len(self.events)}")


class Detector:
    """Stub Presidio: findings keyed by the text it is asked about."""

    def __init__(self, findings: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.findings = findings or {}

    def __call__(self, request: Any, timeout: Any = None) -> Detector:
        import json

        payload = json.loads(request.data)
        text = payload["text"]
        self.last_text = text
        # The analyzer answers with a bare list of entities, not an envelope.
        self._body = json.dumps(self.findings.get(text, [])).encode()
        return self

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> Detector:
        return self

    def __exit__(self, *_: object) -> None:
        return None


def request(**overrides: Any) -> ModelStepRequest:
    base: dict[str, Any] = {
        "run_id": "11111111-1111-1111-1111-111111111111",
        "tenant_id": "lab-a",
        "user_id": "user-alice",
        "agent_id": "docker",
        "task": "why is checkout-api restarting?",
    }
    base.update(overrides)
    return ModelStepRequest(**base)


def as_chat_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    """The same pack text without the acting flag: a pack that may answer directly."""
    monkeypatch.setattr(
        "citadel.workflows.model_step.assemble",
        lambda agent, task: assemble(
            agent, task, pack=replace(load_pack(agent), requires_tool=False)
        ),
    )


def build(
    replies: list[Reply], *, detector: Detector | None = None, cache: AnswerCache | None = None
) -> tuple[ModelActivities, FakeAudit]:
    audit = FakeAudit()
    activities = ModelActivities(
        dsn="postgres://unused",
        audit=audit,
        client_factory=lambda alias: ScriptedClient(replies),
        analyzer=detector or Detector(),
        cache=cache,
    )
    return activities, audit


def answered(
    text: str = "it restarted twice",
    cost: float | None = 0.001,
    model: str = "auto/best-fast",
) -> Reply:
    return Reply(
        content=text,
        tools=(),
        usage=Usage(
            prompt_tokens=100,
            completion_tokens=20,
            cost_usd=cost,
            cost_source="reported" if cost is not None else "unreported",
        ),
        model=model,
        latency_ms=12,
    )


def wants(tool: str, arguments: dict[str, Any], *, model: str = "auto/best-fast") -> Reply:
    return Reply(
        content="checking the container",
        tools=(RequestedTool(name=tool, arguments=arguments),),
        usage=Usage(
            prompt_tokens=120, completion_tokens=30, cost_usd=0.002, cost_source="reported"
        ),
        model=model,
        latency_ms=15,
    )


def test_an_answer_is_returned_with_its_provenance() -> None:
    activities, audit = build([answered()])
    # Step two: an observation is behind the answer, so an acting pack may report it.
    history = [{"role": "user", "content": "[tool result] up 2 restarts"}]

    result = activities.next_step(request(history=history))

    assert (result.status, result.rule_id) == ("answered", "model.answered")
    assert result.content == "it restarted twice"
    assert result.prompt_pack.startswith("docker")
    assert len(result.prompt_digest) == 64
    event = audit.events[-1]
    assert event["event_type"] == "model.call"
    assert event["payload"]["prompt_digest"] == result.prompt_digest
    assert event["payload"]["cost_usd"] == pytest.approx(0.001)
    assert event["payload"]["cost_source"] == "reported"


def test_a_tool_request_is_reported_not_executed_here() -> None:
    """The activity asks; policy and the specialist decide. That separation is the control."""
    activities, audit = build([wants("read_logs", {"service": "checkout-api"})])

    result = activities.next_step(request())

    assert (result.status, result.tool) == ("tool_requested", "read_logs")
    assert result.arguments == {"service": "checkout-api"}
    assert audit.events[-1]["payload"]["requested_tool"] == "read_logs"


def test_a_credential_in_the_task_never_reaches_the_gateway() -> None:
    calls: list[Any] = []

    class NeverCalled(ScriptedClient):
        def complete(self, **kwargs: Any) -> Reply:  # noqa: ANN401
            calls.append(kwargs)
            return answered()

    detector = Detector()
    audit = FakeAudit()
    activities = ModelActivities(
        dsn="postgres://unused",
        audit=audit,
        client_factory=lambda alias: NeverCalled([answered()]),
        analyzer=detector,
    )

    result = activities.next_step(request(task="use token ghp_" + "A" * 36))

    assert result.status == "dlp_blocked"
    assert calls == [], "the prompt left the process"
    assert audit.events[-1]["payload"]["surface"] == "input"


def test_a_later_step_gates_only_the_new_turns(monkeypatch: pytest.MonkeyPatch) -> None:
    """#531: each step scans its new turns once, not the whole growing conversation."""
    as_chat_agent(monkeypatch)
    scanned: list[str] = []

    class Recording(Detector):
        def __call__(self, request: Any, timeout: Any = None) -> Detector:
            import json

            scanned.append(json.loads(request.data)["text"])
            return super().__call__(request, timeout)

    activities, _ = build([answered(), answered()], detector=Recording())
    history = [
        {"role": "assistant", "content": "checking"},
        {"role": "user", "content": "[tool result] up 2 restarts"},
    ]

    activities.next_step(request())
    result = activities.next_step(request(history=history, gated_messages=2))

    assert result.status == "answered"
    assert len(scanned) == 4, "one input and one output gate per step, not a growing scan"
    assert "why is checkout-api restarting?" in scanned[0]
    assert scanned[2] == "[tool result] up 2 restarts"
    assert "why is checkout-api restarting?" not in scanned[2]


def test_a_credential_in_new_history_is_still_refused() -> None:
    activities, audit = build([answered()])
    history = [{"role": "user", "content": "use token ghp_" + "A" * 36}]

    result = activities.next_step(request(history=history, gated_messages=2))

    assert result.status == "dlp_blocked"
    assert audit.events[-1]["payload"]["surface"] == "input"


def test_a_poisoned_reply_never_enters_context() -> None:
    """The reply surface is gated too: an answer is context for the next step."""
    activities, audit = build([answered("here it is: ghp_" + "A" * 36)])

    result = activities.next_step(request())

    assert result.status == "dlp_blocked"
    assert result.content == "", "a blocked reply must not travel further"
    assert audit.events[-1]["payload"]["surface"] == "output"


def test_a_pii_reply_is_served_redacted_and_hashed_as_served(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#351: the detector redacts, so the served text, its hash and the cache row are that text."""
    as_chat_agent(monkeypatch)
    text = "escalate to alice@example.com before the shift"
    detector = Detector(
        {text: [{"start": 12, "end": 29, "entity_type": "EMAIL_ADDRESS", "score": 0.9}]}
    )
    activities, audit, store, _ = cached_build(
        [answered(text, model=PINNED_REPORTS)], detector=detector
    )

    result = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert result.status == "answered"
    assert result.content == "escalate to <EMAIL_ADDRESS> before the shift"
    assert audit.events[-1]["payload"]["output_hash"] == _hash(
        {"content": result.content, "tools": []}
    )
    assert [entry.answer for entry in store.entries.values()] == [result.content]


def test_a_poisoned_cache_row_is_served_redacted(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The app role can write the table, so a row may carry text that never passed the gate."""
    as_chat_agent(monkeypatch)
    pii = "escalate to alice@example.com before the shift"
    detector = Detector(
        {pii: [{"start": 12, "end": 29, "entity_type": "EMAIL_ADDRESS", "score": 0.9}]}
    )
    activities, _, store, _ = cached_build([answered(model=PINNED_REPORTS)], detector=detector)
    activities.next_step(request(model_alias=PINNED_ALIAS))
    key, entry = next(iter(store.entries.items()))
    store.entries[key] = replace(entry, answer=pii)

    served = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert served.rule_id == "cache.hit"
    assert served.content == "escalate to <EMAIL_ADDRESS> before the shift"


def test_a_dlp_refusal_on_the_conversation_is_a_denied_step() -> None:
    """The input gate runs inside `complete`; its refusal must not kill the activity."""

    class Blocked:
        def complete(self, **kwargs: Any) -> Reply:  # noqa: ANN401
            raise dlp.DlpBlocked(
                "dlp_blocked", {"surface": "input", "action": "block", "categories": []}
            )

    audit = FakeAudit()
    activities = ModelActivities(
        dsn="postgres://unused",
        audit=audit,
        client_factory=lambda alias: Blocked(),
        analyzer=Detector(),
    )

    result = activities.next_step(request())

    assert (result.status, result.rule_id) == ("dlp_blocked", "dlp.blocked")
    assert audit.events[-1]["payload"]["status"] == "dlp_blocked"
    assert audit.events[-1]["payload"]["rule_id"] == "dlp.blocked"
    assert audit.events[-1]["payload"]["surface"] == "input"


def test_tool_call_markup_in_content_is_not_an_answer() -> None:
    """#168: an untranslated tool request in prose must not complete the run."""
    bar = "\uff5c"
    payload = {
        "model": "auto/best-fast",
        "choices": [
            {
                "message": {
                    "content": (
                        "I'll verify the state before proposing anything. Starting with "
                        "the container inventory.\n\n"
                        f"<{bar}DSML{bar}calls>\n"
                        f'<{bar}DSML{bar}invoke name="inspect_containers">\n'
                        f"</{bar}DSML{bar}invoke>\n"
                        f"</{bar}DSML{bar}calls>"
                    )
                },
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "cost": 0.001},
    }
    activities, audit = build([parse_reply(payload, latency_ms=1)])

    result = activities.next_step(request(task="restart the reranker"))

    assert (result.status, result.rule_id) == ("refused", "model.tool_markup")
    assert result.content == "", "markup must never surface as the answer"
    assert audit.events[-1]["payload"]["status"] == "refused"
    assert audit.events[-1]["payload"]["rule_id"] == "model.tool_markup"


def test_a_zero_tool_answer_from_an_acting_pack_is_refused() -> None:
    """#209: `tr-84819553` narrated a plan and the ledger recorded `completed`."""
    announcement = (
        "I'll start with the read-only checks - daemon health and the container list - "
        "since they don't depend on each other."
    )
    activities, audit = build([answered(announcement)])

    result = activities.next_step(request(task="check the docker daemon and list containers"))

    assert (result.status, result.rule_id) == ("refused", "model.no_tool_call")
    assert result.content == "", "a plan must not surface as the run's answer"
    assert audit.events[-1]["payload"]["status"] == "refused"
    assert audit.events[-1]["payload"]["rule_id"] == "model.no_tool_call"


def test_the_gate_does_not_fire_once_a_tool_has_been_observed() -> None:
    """The rule is "no observation", not "never answer": a result may be reported."""
    activities, _ = build([answered("the daemon reports two restarts")])
    history = [
        {"role": "assistant", "content": "checking the daemon"},
        {"role": "user", "content": "[tool result] up 2 restarts"},
    ]

    result = activities.next_step(request(history=history))

    assert (result.status, result.rule_id) == ("answered", "model.answered")


def test_a_pack_without_the_flag_may_answer_directly(monkeypatch: pytest.MonkeyPatch) -> None:
    """A chat agent answers from context; acting is the pack's declaration, not a guess."""
    as_chat_agent(monkeypatch)
    activities, _ = build([answered()])

    result = activities.next_step(request())

    assert (result.status, result.rule_id) == ("answered", "model.answered")


def test_an_acting_pack_never_reads_the_answer_cache() -> None:
    """Only a first-step answer is cacheable, and an acting pack's first step must act."""
    activities, audit, store, calls = cached_build([answered(), answered()])

    first = activities.next_step(request())
    second = activities.next_step(request())

    assert (first.status, second.status) == ("refused", "refused")
    assert not store.entries, "a plan must not be stored for a later run to replay"
    assert not [event for event in audit.events if event["event_type"] == "cache.lookup"]
    assert len(calls) == 2


def test_an_unreported_cost_stays_unreported() -> None:
    activities, audit = build([answered(cost=None)])

    result = activities.next_step(request())

    assert result.cost_usd is None
    assert result.cost_source == "unreported"
    assert audit.events[-1]["payload"]["cost_source"] == "unreported"


def test_a_pack_version_that_disagrees_with_disk_is_refused() -> None:
    """A run names the pack it was approved against; using another is a provenance lie."""
    activities, audit = build([answered()])

    result = activities.next_step(request(pack_version="docker-1.0.0@9.9.9"))

    assert (result.status, result.rule_id) == ("refused", "pack.version_mismatch")
    assert audit.events[-1]["event_type"] == "model.call"


def test_an_unknown_agent_is_refused_rather_than_prompted() -> None:
    activities, _ = build([answered()])

    result = activities.next_step(request(agent_id="nobody"))

    assert result.status == "refused"
    assert result.rule_id.startswith("pack.")


def test_a_gateway_outage_is_a_failed_step_not_an_exception() -> None:
    audit = FakeAudit()

    class Down:
        def complete(self, **kwargs: Any) -> Reply:  # noqa: ANN401
            raise ModelUnavailable("gateway unreachable")

    activities = ModelActivities(
        dsn="postgres://unused",
        audit=audit,
        client_factory=lambda alias: Down(),
        analyzer=Detector(),
    )

    result = activities.next_step(request())

    assert (result.status, result.rule_id) == ("unavailable", "model.unavailable")
    assert "unreachable" in result.detail


def test_history_is_appended_after_the_task() -> None:
    """Step two must see what step one said; the task stays where it was."""
    from citadel.workflows.model_step import _messages

    history = [
        {"role": "assistant", "content": "checking"},
        {"role": "user", "content": "[tool result] ok"},
    ]
    turns = _messages(request(history=history), "system text")

    assert [turn["role"] for turn in turns] == ["system", "user", "assistant", "user"]
    assert turns[1]["content"] == "why is checkout-api restarting?"


def cached_build(
    replies: list[Reply], *, detector: Detector | None = None, seen: list[str] | None = None
) -> tuple[ModelActivities, FakeAudit, InMemoryCacheStore, list[int]]:
    """A model step with a cache, counting how often the gateway is asked."""
    calls: list[int] = []
    audit = FakeAudit()
    remaining = iter(replies)

    def factory(alias: str) -> ScriptedClient:
        calls.append(1)
        if seen is not None:
            seen.append(alias)
        return ScriptedClient([next(remaining)])

    store = InMemoryCacheStore()
    activities = ModelActivities(
        dsn="postgres://unused",
        audit=audit,
        client_factory=factory,
        analyzer=detector or Detector(),
        cache=AnswerCache(backend=store),
    )
    return activities, audit, store, calls


def test_a_cached_answer_skips_the_second_model_call(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    as_chat_agent(monkeypatch)
    replies = [answered(model=PINNED_REPORTS), answered(model=PINNED_REPORTS)]
    activities, audit, _, calls = cached_build(replies)

    first = activities.next_step(request(model_alias=PINNED_ALIAS))
    second = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert (first.status, first.rule_id) == ("answered", "model.answered")
    assert (second.status, second.rule_id) == ("answered", "cache.hit")
    assert second.content == first.content
    assert (second.cost_usd, second.cost_source) == (0.0, "reported")
    assert len(calls) == 1, "a hit must not spend a model call"
    decisions = [
        event["payload"]["decision"]
        for event in audit.events
        if event["event_type"] == "cache.lookup"
    ]
    assert decisions == ["miss", "exact"]


def test_two_planned_nodes_key_the_cache_by_their_own_pack(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR-032 verification 4: a node's key names its own pack, not the primary's.

    Both nodes carry the same task, so only the agent and the pack keep one node's
    answer from being served to the other through the semantic path.
    """
    as_chat_agent(monkeypatch)
    keys: list[Any] = []

    def spy(request_: ModelStepRequest, prompt: Any, pin: Any) -> Any:  # noqa: ANN401
        keys.append(_cache_key(request_, prompt, pin))
        return keys[-1]

    monkeypatch.setattr("citadel.workflows.model_step._cache_key", spy)
    activities, audit, _, calls = cached_build(
        [answered(model=PINNED_REPORTS), answered(model=PINNED_REPORTS)]
    )
    task = "why is checkout-api restarting?"
    primary = request(agent_id="docker", task=task, model_alias=PINNED_ALIAS)
    node = request(agent_id="github", task=task, model_alias=PINNED_ALIAS)

    activities.next_step(primary)
    activities.next_step(node)
    again = activities.next_step(primary)

    assert [(key.agent_id, key.prompt_pack_version) for key in keys] == [
        ("docker", load_pack("docker").name),
        ("github", load_pack("github").name),
        ("docker", load_pack("docker").name),
    ]
    assert keys[0].partition() != keys[1].partition(), "one node's key is not another's"
    assert again.rule_id == "cache.hit", "a node reuses its own answer"
    assert len(calls) == 2, "the second node must not reuse the first node's answer"
    decisions = [
        event["payload"]["decision"]
        for event in audit.events
        if event["event_type"] == "cache.lookup"
    ]
    assert decisions == ["miss", "miss", "exact"]


def test_every_cache_event_carries_the_trajectory_schema_fields(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sampled run is refused if one cache event is incomplete (#247)."""
    as_chat_agent(monkeypatch)
    activities, audit, _, _ = cached_build(
        [answered(model=PINNED_REPORTS), answered(model=PINNED_REPORTS)]
    )

    activities.next_step(request(model_alias=PINNED_ALIAS))
    activities.next_step(request(model_alias="auto/best-fast"))

    events = [event for event in audit.events if event["event_type"] == "cache.lookup"]
    assert {event["payload"]["decision"] for event in events} == {"miss", "uncacheable_alias"}
    for event in events:
        # `audit_id` is attached by the exporter from the audit row, not the payload.
        missing = EVENT_FIELDS["cache.lookup"] - set(event["payload"]) - {"audit_id"}
        assert not missing, f"{event['payload']['decision']} misses {sorted(missing)}"


def test_a_tool_request_is_never_cached(pinned: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a plain answer is cacheable, so no tool result can be replayed."""
    as_chat_agent(monkeypatch)
    activities, audit, _, calls = cached_build(
        [
            wants("read_logs", {"service": "checkout-api"}, model=PINNED_REPORTS),
            answered(model=PINNED_REPORTS),
        ]
    )

    first = activities.next_step(request(model_alias=PINNED_ALIAS))
    second = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert first.rule_id == "model.tool_requested"
    assert second.rule_id == "model.answered"
    assert len(calls) == 2
    decisions = [
        event["payload"]["decision"]
        for event in audit.events
        if event["event_type"] == "cache.lookup"
    ]
    assert decisions == ["miss", "miss"]


def test_an_output_blocked_answer_is_not_stored(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    as_chat_agent(monkeypatch)
    secret = "here it is: ghp_" + "A" * 36
    activities, _, store, _ = cached_build(
        [answered(secret, model=PINNED_REPORTS), answered("clean", model=PINNED_REPORTS)]
    )

    blocked = activities.next_step(request(model_alias=PINNED_ALIAS))
    assert blocked.status == "dlp_blocked"
    assert not store.entries, "a refused answer must not be cached"

    again = activities.next_step(request(model_alias=PINNED_ALIAS))
    assert again.rule_id == "model.answered"


def test_a_later_step_does_not_read_the_cache(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A conversation with tool output cannot be answered by a first-step entry."""
    as_chat_agent(monkeypatch)
    replies = [answered(model=PINNED_REPORTS), answered(model=PINNED_REPORTS)]
    activities, _, _, calls = cached_build(replies)

    activities.next_step(request(model_alias=PINNED_ALIAS))
    later = activities.next_step(
        request(
            model_alias=PINNED_ALIAS,
            history=[{"role": "user", "content": "[tool result] ok"}],
        )
    )

    assert later.rule_id == "model.answered"
    assert len(calls) == 2


def test_a_combo_alias_is_never_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    """RT-CACHE-05: a combo reports no member, so nothing may be stored."""
    as_chat_agent(monkeypatch)
    activities, audit, store, calls = cached_build([answered(), answered()])

    activities.next_step(request(model_alias="auto/best-fast"))

    assert not store.entries, "a combo's answer cannot prove which model wrote it"
    assert len(calls) == 1

    activities.next_step(request(model_alias="auto/best-fast"))
    assert len(calls) == 2, "an uncached alias must ask the gateway again"
    decisions = [
        event["payload"]["decision"]
        for event in audit.events
        if event["event_type"] == "cache.lookup"
    ]
    assert decisions == ["uncacheable_alias", "uncacheable_alias"]


def test_a_pinned_alias_sends_the_concrete_id_and_stores_both_names(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    as_chat_agent(monkeypatch)
    seen: list[str] = []
    activities, _, store, _ = cached_build([answered(model=PINNED_REPORTS)], seen=seen)

    result = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert result.rule_id == "model.answered"
    assert seen == [PINNED_REQUEST], "the alias itself names no cacheable model"
    assert [(entry.answer_model, entry.model_alias) for entry in store.entries.values()] == [
        (PINNED_REPORTS, PINNED_ALIAS)
    ]


def test_the_shipped_documentation_pack_caches_its_first_answer(pinned: Path) -> None:
    """#343: the cache has a live caller - a docs run's first reply is an answer.

    No monkeypatched pack here: this is `skills/docs` on disk, and the decision
    list proves a miss followed by an exact hit on the same partition.
    """
    replies = [answered(model=PINNED_REPORTS), answered(model=PINNED_REPORTS)]
    activities, audit, store, calls = cached_build(replies)

    first = activities.next_step(
        request(agent_id="docs", pack_version="docs-1.0.0", model_alias=PINNED_ALIAS)
    )
    second = activities.next_step(
        request(agent_id="docs", pack_version="docs-1.0.0", model_alias=PINNED_ALIAS)
    )

    assert (first.status, first.rule_id) == ("answered", "model.answered")
    assert (second.status, second.rule_id) == ("answered", "cache.hit")
    assert second.content == first.content
    assert len(calls) == 1, "a hit must not spend a model call"
    decisions = [
        event["payload"]["decision"]
        for event in audit.events
        if event["event_type"] == "cache.lookup"
    ]
    assert decisions == ["miss", "exact"]
    assert [(entry.answer_model, entry.model_alias) for entry in store.entries.values()] == [
        (PINNED_REPORTS, PINNED_ALIAS)
    ]


def test_a_shipped_acting_pack_never_builds_a_cache_key(pinned: Path) -> None:
    """#343: the rule that made the cache unreachable still holds for acting packs.

    `docker` is not monkeypatched into a chat agent here: its first prose reply is
    a plan, so it is refused and no `cache.lookup` is even attempted.
    """
    activities, audit, store, calls = cached_build(
        [answered(model=PINNED_REPORTS), answered(model=PINNED_REPORTS)]
    )

    first = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert (first.status, first.rule_id) == ("refused", "model.no_tool_call")
    assert not store.entries
    assert [event for event in audit.events if event["event_type"] == "cache.lookup"] == [], (
        "an acting pack must not build a key from a plan"
    )
    assert len(calls) == 1


def test_a_gateway_model_that_disagrees_with_the_pin_is_not_stored(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RT-CACHE-05: the pin is authority, the gateway is evidence, neither is ignored."""
    as_chat_agent(monkeypatch)
    activities, audit, store, _ = cached_build([answered(model="auto")])

    result = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert result.rule_id == "model.answered", "the run still gets its answer"
    assert not store.entries, "no row may claim provenance the gateway contradicts"
    recorded = [event["payload"] for event in audit.events if event["event_type"] == "cache.lookup"]
    assert recorded[-1]["decision"] == "provenance_mismatch"
    assert (recorded[-1]["expected"], recorded[-1]["model"]) == (PINNED_REPORTS, "auto")


def test_an_unreadable_pin_map_caches_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A cache-provenance file that cannot be read turns the cache off, not the run."""
    monkeypatch.setenv("CITADEL_MODEL_ALIASES", str(tmp_path / "absent.json"))
    as_chat_agent(monkeypatch)
    activities, _, store, _ = cached_build([answered()])

    result = activities.next_step(request())

    assert result.status == "answered"
    assert not store.entries


@pytest.mark.parametrize(
    "name", ["policy_version", "tool_context_version", "authorization_model_id"]
)
def test_a_key_path_read_that_fails_is_a_miss(
    name: str, pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR-030 phase 3: nothing the key reads may crash the step."""
    as_chat_agent(monkeypatch)

    def unavailable() -> str:
        raise VersionUnavailable(f"{name} unavailable")

    monkeypatch.setattr(f"citadel.workflows.model_step.{name}", unavailable)
    activities, audit, store, calls = cached_build([answered(model=PINNED_REPORTS)])

    result = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert result.status == "answered", "an unavailable key is a miss, not a failed run"
    assert len(calls) == 1, "the model call still happens"
    assert not store.entries
    recorded = [event["payload"] for event in audit.events if event["event_type"] == "cache.lookup"]
    assert [payload["decision"] for payload in recorded] == ["key_unavailable"]
    assert name in recorded[0]["reason"]


def test_a_new_authorization_model_misses_the_old_partition(
    pinned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A schema swap that leaves model.json alone must still rotate the key."""
    as_chat_agent(monkeypatch)
    replies = [answered(model=PINNED_REPORTS), answered(model=PINNED_REPORTS)]
    activities, _, store, calls = cached_build(replies)

    activities.next_step(request(model_alias=PINNED_ALIAS))
    monkeypatch.setattr(
        "citadel.workflows.model_step.authorization_model_id", lambda: "sha256:model-2"
    )
    second = activities.next_step(request(model_alias=PINNED_ALIAS))

    assert second.rule_id == "model.answered"
    assert len(calls) == 2
    assert len(store.entries) == 2, "the two models cannot share a partition"


def route_build() -> tuple[Any, FakeAudit]:
    from citadel.workflows.model_step import RouteActivities

    audit = FakeAudit()
    return RouteActivities(audit=audit, analyzer=Detector()), audit


def route_request(task: str) -> Any:
    from citadel.workflows.payloads import ModelRouteRequest

    return ModelRouteRequest(
        run_id="11111111-1111-1111-1111-111111111111",
        tenant_id="lab-a",
        user_id="user-alice",
        agent_id="docker",
        task=task,
    )


def test_the_route_activity_records_a_stage_one_match() -> None:
    """ADR-018 decision 4: the tier, the rule and the table are in one event."""
    activities, audit = route_build()

    result = activities.route_model(route_request("summarise this runbook page"))

    payload = next(
        event["payload"]
        for event in audit.events
        if event["event_type"] == "routing.model_decision"
    )
    assert result.alias
    assert payload["stage"] == "intent"
    assert payload["model_tier"] == "fast"
    assert payload["matched_rule_ids"] == ["fast.summarise"]
    assert payload["table_sha256"].startswith("sha256:")
    assert len(payload["task_sha256"]) == 64
    assert "summarise this runbook page" not in str(payload), (
        "the task text never enters the ledger"
    )


def test_a_table_read_failure_keeps_the_runs_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from citadel.model_routing import DEFAULT_MODEL, TierError

    def gone() -> Any:
        raise TierError("tier table unreadable: missing")

    monkeypatch.setattr("citadel.workflows.model_step.load_tiers", gone)
    activities, audit = route_build()

    result = activities.route_model(route_request("diagnose the outage"))

    payload = next(
        event["payload"]
        for event in audit.events
        if event["event_type"] == "routing.model_decision"
    )
    assert result.alias == DEFAULT_MODEL, "the run does not lose its model"
    assert payload["stage"] == "unavailable"
    assert payload["failure"].startswith("table:")


def test_a_repair_ask_names_the_refusal_and_the_tool_manifest() -> None:
    class Capturing(ScriptedClient):
        def __init__(self) -> None:
            super().__init__([wants("read_logs", {"service": "checkout-api"})])
            self.messages: list[dict[str, Any]] = []

        def complete(self, **kwargs: Any) -> Reply:  # noqa: ANN401
            self.messages = list(kwargs["messages"])
            return super().complete(**kwargs)

    client = Capturing()
    activities = ModelActivities(
        dsn="postgres://unused",
        audit=FakeAudit(),
        client_factory=lambda alias: client,
        analyzer=Detector(),
    )
    result = activities.next_step(request(repair_rule="model.no_tool_call"))

    assert result.status == "tool_requested"
    repair = client.messages[-1]["content"]
    assert repair.startswith("platform: the previous reply was refused as model.no_tool_call")
    assert "read_logs" in repair
    assert "inspect_containers" in repair


def test_a_repair_turn_still_refuses_prose() -> None:
    activities, _ = build([answered("still talking")])
    result = activities.next_step(request(repair_rule="model.no_tool_call"))
    assert (result.status, result.rule_id) == ("refused", "model.no_tool_call")
