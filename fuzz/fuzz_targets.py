"""Coverage-guided fuzz targets for the three parsers between a model and a shell.

`tests/test_fuzz_properties.py` asserts the same invariants with Hypothesis on
every `make check`; this harness replays them under libFuzzer, so a counterexample
can be minimised and kept as a corpus entry instead of a one-off example.

    make fuzz                                      # all three, 30 s each
    uv run --group fuzz python fuzz/fuzz_targets.py allowlist -max_total_time=60

OpenSSF Scorecard's Fuzzing check credits a Python project for a target it can
see in the tree, and what it looks for is this `import atheris`. The credit is
only worth having if the targets run, so `make fuzz` runs them; the check itself
never executes anything.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import atheris

with atheris.instrument_imports():
    from citadel import dlp
    from citadel.policy import load_catalog
    from citadel.tools import CommandDenied, build_argv, match

URL = "http://presidio:3000"
BODY = Path("/tmp/citadel-pr-text/0123456789abcdef.txt")
# The characters `citadel.tools.allowlist` refuses on every token it accepts.
METACHARACTERS = frozenset(";|&$`<>\n\r\x00")

EXECUTABLE = {
    name: spec
    for name, spec in load_catalog().items()
    if spec.command is not None and spec.tier != "T2"
}


def _assert_safe(tokens: list[str]) -> None:
    """No accepted token carries shell syntax, a path or a traversal."""
    for index, token in enumerate(tokens):
        assert not (set(token) & METACHARACTERS), f"metacharacter accepted at {index}"
        if token.startswith("/"):
            assert index > 0 and tokens[index - 1] == "--body-file", (
                f"absolute path accepted at {index}"
            )
        if ".." in token:
            parts = token.split("/", 4)
            assert token.startswith("repos/") and "..." in token, f"traversal at {index}"
            assert len(parts) == 5 and parts[3] == "compare", "`..` outside the compare shape"


def fuzz_allowlist(data: bytes) -> None:
    """Accepting is the interesting branch: then the argv must be safe."""
    provider = atheris.FuzzedDataProvider(data)
    tokens = [
        provider.ConsumeUnicodeNoSurrogates(24)
        for _ in range(provider.ConsumeIntInRange(0, 8))
    ]
    agent = provider.PickValueInList(["docker", "github", "researcher"])

    try:
        entry = match(tokens, agent=agent)
    except CommandDenied:
        return

    assert tokens[: len(entry.argv)] == list(entry.argv), "accepted tokens are not a prefix"
    assert entry.agent == agent
    _assert_safe(tokens)


def fuzz_argv_builder(data: bytes) -> None:
    """Whatever the argument map holds, the built argv passes the same matcher."""
    provider = atheris.FuzzedDataProvider(data)
    tool = provider.PickValueInList(sorted(EXECUTABLE))
    spec = EXECUTABLE[tool]

    arguments: dict[str, Any] = {}
    for param in spec.params:
        if provider.ConsumeBool():
            arguments[param.name] = provider.ConsumeUnicodeNoSurrogates(48)

    try:
        argv, entry = build_argv(tool, arguments, body_path=BODY)
    except CommandDenied:
        return

    assert entry.id == spec.command
    assert argv[: len(entry.argv)] == list(entry.argv)
    assert argv[len(entry.argv) : len(entry.argv) + len(spec.args)] == list(spec.args)
    assert all(isinstance(token, str) for token in argv)
    _assert_safe(argv)


class _NothingFound:
    """`presidio` answering with no spans: only the hard rules can fire."""

    def __init__(self, _request: Any, timeout: Any = None) -> None:
        pass

    def read(self) -> bytes:
        return b"[]"

    def __enter__(self) -> _NothingFound:
        return self

    def __exit__(self, *_: Any) -> None:
        return None


def fuzz_dlp_rules(data: bytes) -> None:
    """A credential blocks on every surface; no text is ever rewritten on block."""
    provider = atheris.FuzzedDataProvider(data)
    text = provider.ConsumeUnicodeNoSurrogates(200)
    surface = provider.PickValueInList(["input", "output", "record"])

    verdict = dlp.inspect(text, surface=surface, analyzer_url=URL, opener=_NothingFound)

    assert verdict.action in {"pass", "redact", "block"}
    if any(pattern.search(text) for _category, pattern in dlp.SECRET_RULES):
        assert verdict.action == "block", "a credential passed the hard rules"
        assert verdict.text == text
    if verdict.action == "pass":
        assert verdict.text == text
        assert verdict.findings == ()
    summary = json.dumps(verdict.summary())
    for _category, pattern in dlp.SECRET_RULES:
        for found in pattern.finditer(text):
            assert found.group(0) not in summary, "the audit summary carries the secret"


TARGETS: dict[str, Any] = {
    "allowlist": fuzz_allowlist,
    "argv-builder": fuzz_argv_builder,
    "dlp-rules": fuzz_dlp_rules,
}


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] not in TARGETS:
        names = ",".join(TARGETS)
        raise SystemExit(f"usage: {sys.argv[0]} {{{names}}} [libFuzzer flags]")
    target = TARGETS[sys.argv[1]]
    del sys.argv[1]
    atheris.Setup(sys.argv, target)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
