"""Property-based tests for the three parsers between a model and a shell.

The argv builder turns a tool name and an argument map into tokens, the allowlist
matcher decides whether those tokens may run, and the DLP rules decide what may
leave. Each parses caller-controlled data on a security boundary, so what matters
is the invariant, not the example: whatever the input, no shell syntax reaches a
token, the matcher never accepts a command it does not name, a credential never
passes, and an unreadable detector answer is a refusal rather than a crash.

`fuzz/fuzz_targets.py` asserts the same invariants under Atheris, so a
counterexample here can be minimised and kept there as a corpus entry.
"""

from __future__ import annotations

import ast
import json
import string
from pathlib import Path
from typing import Any

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from citadel import dlp
from citadel.policy import load_catalog
from citadel.tools import CommandDenied, build_argv, load_allowlist, match

URL = "http://presidio:3000"
BODY = Path("/tmp/citadel-pr-text/0123456789abcdef.txt")
# The characters `citadel.tools.allowlist` refuses on every token it accepts.
METACHARACTERS = frozenset(";|&$`<>\n\r\x00")
SURFACES = st.sampled_from(["input", "output", "record"])
AGENTS = st.sampled_from(["docker", "github", "researcher"])
# No deadline: a property over a few hundred characters of regex input is allowed
# to take longer on a loaded runner than Hypothesis' 200 ms default.
PROPERTY = settings(deadline=None, max_examples=200)

EXECUTABLE = {
    name: spec
    for name, spec in load_catalog().items()
    if spec.command is not None and spec.tier != "T2"
}


class _Response:
    """The two methods `dlp._analyze` reads from an HTTP response."""

    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *_: Any) -> None:
        return None


def _detector(payload: Any) -> Any:  # noqa: ANN401 - the opener protocol is untyped
    def opener(_request: Any, timeout: Any = None) -> _Response:
        return _Response(json.dumps(payload).encode())

    return opener


# What presidio-analyzer:2.2.362 answers when it finds nothing. The hard rules
# have to stand on their own from here.
NOTHING_FOUND = _detector([])


# ─────────────────────────── allowlist matcher ───────────────────────────


@given(tokens=st.lists(st.text(max_size=32), max_size=8), agent=AGENTS)
@PROPERTY
def test_the_matcher_denies_or_returns_a_prefix_with_no_shell_syntax(
    tokens: list[str], agent: str
) -> None:
    """Accepting is the only interesting outcome; then the argv must be safe.

    The matcher is the last thing between a caller-influenced token and
    `subprocess.run(..., shell=False)`, so an accepted token that carries `;`,
    `$(`, a newline or a null byte is the failure this property exists for. A
    path is allowed only as the operator's `--body-file` value, and `..` only as
    the `BASE...HEAD` of the fixed compare shape.
    """
    try:
        entry = match(tokens, agent=agent)
    except CommandDenied:
        return
    assert entry.agent == agent
    assert tokens[: len(entry.argv)] == list(entry.argv)
    for index, token in enumerate(tokens):
        assert not (set(token) & METACHARACTERS), f"shell metacharacter accepted at {index}"
        if token.startswith("/"):
            assert index > 0 and tokens[index - 1] == "--body-file", (
                f"absolute path accepted at {index}"
            )
        if ".." in token:
            parts = token.split("/", 4)
            assert token.startswith("repos/") and "..." in token, f"traversal at {index}"
            assert len(parts) == 5 and parts[3] == "compare", "`..` outside the compare shape"


@given(
    entry=st.sampled_from(load_allowlist()),
    extra=st.lists(st.text(max_size=16), max_size=3),
)
@PROPERTY
def test_extra_tokens_never_promote_a_command_to_another(
    entry: Any, extra: list[str]
) -> None:
    """One entry's argv plus arguments stays that entry, or is refused.

    Every prefix in `commands.json` is unique, so appending cannot turn
    `docker logs` into another allowlisted command; it can only be denied. This
    is what makes the tier on the returned entry trustworthy.
    """
    try:
        found = match([*entry.argv, *extra], agent=entry.agent)
    except CommandDenied:
        return
    assert found.argv == entry.argv


@given(tokens=st.lists(st.text(max_size=32), max_size=8), agent=st.text(max_size=8))
@PROPERTY
def test_the_matcher_has_no_failure_mode_other_than_denial(
    tokens: list[str], agent: str
) -> None:
    """A parser that raises TypeError on an odd token is a 500, not a decision."""
    try:
        match(tokens, agent=agent)
    except CommandDenied:
        return


# ───────────────────────────── argv builder ─────────────────────────────


def _arguments(spec: Any) -> st.SearchStrategy[dict[str, Any]]:
    names = sorted(param.name for param in spec.params)
    if not names:
        return st.just({})
    value = st.one_of(
        st.text(max_size=48),
        st.integers(),
        st.none(),
        st.booleans(),
        st.lists(st.text(max_size=8), max_size=2),
    )
    return st.dictionaries(st.sampled_from(names), value, max_size=len(names))


@st.composite
def tool_calls(draw: Any) -> tuple[str, dict[str, Any]]:
    tool = draw(st.sampled_from(sorted(EXECUTABLE)))
    return tool, draw(_arguments(EXECUTABLE[tool]))


@given(call=tool_calls())
@PROPERTY
def test_the_builder_never_emits_an_argv_the_matcher_refuses(
    call: tuple[str, dict[str, Any]]
) -> None:
    """Built argv is re-verified by the same matcher, and it has to agree.

    A builder that can produce tokens the matcher would deny is a gap between
    what the catalog authorises and what runs. Whatever the caller puts in the
    argument map - non-strings, overlong values, flags, shell syntax - the
    result is either a refusal or an argv the allowlist accepts, with the
    catalog's pinned prefix intact.
    """
    tool, arguments = call
    spec = EXECUTABLE[tool]

    try:
        argv, entry = build_argv(tool, arguments, body_path=BODY)
    except CommandDenied:
        return

    assert entry.id == spec.command
    assert argv[: len(entry.argv)] == list(entry.argv)
    assert argv[len(entry.argv) : len(entry.argv) + len(spec.args)] == list(spec.args)
    assert all(isinstance(token, str) for token in argv)
    assert not any(set(token) & METACHARACTERS for token in argv)
    assert match(argv, agent=spec.agent).id == entry.id


@given(body=st.text(max_size=300))
@PROPERTY
def test_the_pr_body_never_reaches_the_argv(body: str) -> None:
    """Prose travels in the operator's file, not in a token a caller named."""
    marker = "body-sentinel-9f2c41"
    arguments = {
        "repo": "acme/infra",
        "base": "main",
        "head": "fix/oom",
        "title": "Restart checkout-api on OOM",
        "body": marker + body,
    }
    with pytest.raises(CommandDenied, match="written to a file first"):
        build_argv("open_remediation_pr", arguments)

    argv, _ = build_argv("open_remediation_pr", arguments, body_path=BODY)
    assert "--body-file" in argv
    assert str(BODY) in argv
    assert marker not in " ".join(argv)


@st.composite
def calls_with_an_undeclared_name(draw: Any) -> tuple[str, dict[str, Any]]:
    tool = draw(st.sampled_from(sorted(EXECUTABLE)))
    known = {param.name for param in EXECUTABLE[tool].params}
    name = draw(st.text(min_size=1, max_size=12).filter(lambda candidate: candidate not in known))
    return tool, {name: draw(st.text(max_size=12))}


@given(call=calls_with_an_undeclared_name())
@PROPERTY
def test_an_undeclared_argument_is_always_refused(call: tuple[str, dict[str, Any]]) -> None:
    """The catalog is the closed set of names; anything else is a refusal."""
    tool, arguments = call
    with pytest.raises(CommandDenied, match="unexpected arguments"):
        build_argv(tool, arguments, body_path=BODY)


# ─────────────────────────────── DLP rules ───────────────────────────────

# Synthetic, and assembled from parts: a literal credential in a test file is a
# leaked credential to Gitleaks, which scans the history (tests/test_dlp.py hit
# the same wall in #252). The rules under test see the joined text, unchanged.
SECRETS: dict[str, str] = {
    "GITHUB_TOKEN": "ghp_" + "A1b2C3d4" * 5,
    "GITHUB_PAT": "github_pat_" + "A1b2C3d4" * 4,
    # {"alg":"EdDSA"} . {"iss":"citadel"} . "signature_test_value_for_dlp"
    "JWT": ".".join(("eyJhbGciOiJFZERTQSJ9", "eyJpc3MiOiJjaXRhZGVsIn0", "c2ln" * 8)),
    "AWS_ACCESS_KEY": "AKIA" + "ABCDEFGH12345678",
    "PRIVATE_KEY": "-----BEGIN RSA PRIVATE KEY-----",
    "AGE_SECRET_KEY": "AGE-SECRET-KEY-1" + "Q" * 58,
    "SLACK_TOKEN": "xoxb-" + "1234567890-abcdef",
    "BEARER_TOKEN": "Bearer " + "a1B2" * 6,
    "CONNECTION_STRING": "postgres://" + "citadel:hunter2" + "@postgres:5432/ci" + "tadel",
}


# Found by this property on CI: `Bearer` in the surrounding text matches
# BEARER_TOKEN over the AGE key, and the merge keeps one category for the span.
@example(("AGE_SECRET_KEY", SECRETS["AGE_SECRET_KEY"]), "input", "Bearer")
@given(
    case=st.sampled_from(sorted(SECRETS.items())),
    surface=SURFACES,
    wrapper=st.text(alphabet=string.ascii_letters + " ", max_size=40),
)
@PROPERTY
def test_a_credential_always_blocks_even_when_the_detector_misses(
    case: tuple[str, str], surface: str, wrapper: str
) -> None:
    """Redaction is for text that can be scrubbed; a credential has to be refused.

    The stub detector finds nothing, which is what a token looks like to a NER
    model. On every surface, and in any surrounding text, the hard rule still
    decides, the text is never rewritten, and the category is auditable without
    the value.

    The secret has to sit inside a blocking span rather than own one: a wrapper
    that itself matches a rule (`Bearer` before an AGE key) merges the two, and
    one span keeps one category.
    """
    _category, secret = case
    text = f"{wrapper} {secret} {wrapper}"

    verdict = dlp.inspect(text, surface=surface, analyzer_url=URL, opener=NOTHING_FOUND)

    assert verdict.action == "block"
    matched = dict(dlp.SECRET_RULES)[_category].search(text)
    assert matched is not None, "the planted credential is not the shape the rule expects"
    assert any(
        finding.action == "block"
        and finding.start <= matched.start()
        and matched.end() <= finding.end
        for finding in verdict.findings
    ), "the credential match is not inside a blocking finding"
    assert verdict.text == text, "blocked text is returned untouched for the caller to discard"
    assert secret not in json.dumps(verdict.summary())


@given(text=st.text(max_size=400), surface=SURFACES)
@PROPERTY
def test_without_detector_spans_every_verdict_still_explains_itself(
    text: str, surface: str
) -> None:
    """A finding-free detector answer leaves only the rules; they must be legible."""
    verdict = dlp.inspect(text, surface=surface, analyzer_url=URL, opener=NOTHING_FOUND)

    assert all(finding.source == "hard_rule" for finding in verdict.findings)
    if verdict.action == "pass":
        assert verdict.text == text
        assert verdict.findings == ()
    elif verdict.action == "block":
        assert verdict.text == text
    else:
        assert verdict.action == "redact"
        assert verdict.findings
        assert verdict.text != text


@st.composite
def text_with_spans(draw: Any) -> tuple[str, list[dict[str, Any]]]:
    text = draw(st.text(max_size=120))
    if not text:
        return text, []
    spans: list[dict[str, Any]] = []
    for _ in range(draw(st.integers(min_value=0, max_value=3))):
        start = draw(st.integers(min_value=0, max_value=len(text) - 1))
        end = draw(st.integers(min_value=start + 1, max_value=len(text)))
        spans.append(
            {
                "entity_type": draw(
                    st.sampled_from(
                        ["PERSON", "IP_ADDRESS", "EMAIL_ADDRESS", "AHV", "CREDIT_CARD"]
                    )
                ),
                "start": start,
                "end": end,
                "score": draw(st.floats(min_value=0, max_value=1, allow_nan=False)),
            }
        )
    return text, spans


@given(case=text_with_spans(), surface=SURFACES)
@PROPERTY
def test_any_readable_detector_answer_produces_a_consistent_verdict(
    case: tuple[str, list[dict[str, Any]]], surface: str
) -> None:
    """Overlapping spans, zero-width scores and odd offsets still merge once.

    Redaction has to be stable: the placeholders it writes are not themselves
    findings, so a second pass over the redacted text passes. That is what stops
    a placeholder from being redacted again, or a partial span from surviving.
    """
    text, spans = case

    verdict = dlp.inspect(text, surface=surface, analyzer_url=URL, opener=_detector(spans))

    assert verdict.action in {"pass", "redact", "block"}
    assert verdict.summary()["action"] == verdict.action
    if verdict.action == "pass":
        assert verdict.text == text
        assert verdict.findings == ()
    if verdict.action == "block":
        assert verdict.text == text
    if verdict.action == "redact":
        assert verdict.text != text
        again = dlp.inspect(verdict.text, surface="output", analyzer_url=URL, opener=NOTHING_FOUND)
        assert again.action == "pass", "redaction left something a rule matches"


@given(text=st.text(min_size=1, max_size=120))
@PROPERTY
def test_the_detector_is_given_the_text_unchanged(text: str) -> None:
    """A lossy request body would analyse different text than the caller's."""
    seen: list[dict[str, Any]] = []

    def opener(request: Any, timeout: Any = None) -> _Response:
        seen.append(json.loads(request.data))
        return _Response(b"[]")

    dlp.inspect(text, surface="output", analyzer_url=URL, opener=opener)

    assert seen and seen[0]["text"] == text


JSONISH = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=8),
    lambda children: st.lists(children, max_size=4)
    | st.dictionaries(st.text(max_size=6), children, max_size=4),
    max_leaves=6,
)


@given(payload=JSONISH, text=st.text(max_size=40))
@PROPERTY
def test_an_unreadable_detector_answer_is_a_refusal_not_a_crash(
    payload: Any, text: str
) -> None:
    """Dropping a span shape it does not know is how redaction silently stops.

    The detector answers over HTTP with no schema, so the reader has to refuse a
    payload it cannot parse - and refuse it as `DlpUnavailable`, not as an
    IndexError or a TypeError that surfaces as a 500.
    """
    try:
        verdict = dlp.inspect(text, surface="output", analyzer_url=URL, opener=_detector(payload))
    except dlp.DlpUnavailable:
        return
    except Exception as exc:  # noqa: BLE001 - the property is that this cannot happen
        raise AssertionError(f"unreadable payload escaped as {type(exc).__name__}") from exc
    assert verdict.action in {"pass", "redact", "block"}


# ─────────────────────── the Atheris harness itself ───────────────────────

HARNESS = Path(__file__).resolve().parents[1] / "fuzz" / "fuzz_targets.py"


def test_scorecards_fuzzing_probe_finds_a_real_harness() -> None:
    """Scorecard credits `import atheris` in the tree; a marker file would lie.

    It reads the repository, not a build result, so the file it finds has to be
    the harness `make fuzz` runs. This pins the import, the dispatch table and
    the three targets that table has to name.
    """
    tree = ast.parse(HARNESS.read_text(encoding="utf-8"))
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert "atheris" in imported

    functions = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    assert {"fuzz_allowlist", "fuzz_argv_builder", "fuzz_dlp_rules"} <= functions

    def defines_targets(node: ast.stmt) -> set[str]:
        if isinstance(node, ast.Assign):
            return {target.id for target in node.targets if isinstance(target, ast.Name)}
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            return {node.target.id}
        return set()

    table = next(node for node in tree.body if "TARGETS" in defines_targets(node))
    assert isinstance(table, ast.Assign | ast.AnnAssign)
    value = table.value
    assert isinstance(value, ast.Dict)
    dispatched = {target.id for target in value.values if isinstance(target, ast.Name)}
    assert dispatched == {"fuzz_allowlist", "fuzz_argv_builder", "fuzz_dlp_rules"}
