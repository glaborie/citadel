# smellcheck: disable-file SC505 -- the catalog is the one source of truth for
# tools (ADR-004), so many readers is the design, not shotgun surgery.
"""Tool catalog loading. A tool absent from the catalog can never be authorised."""

from __future__ import annotations

import json
from dataclasses import dataclass

# Python 3.12+ target; the python37 compatibility rule does not apply.
# nosemgrep: python.lang.compatibility.python37.python37-compatibility-importlib2
from importlib import resources
from typing import Any


@dataclass(frozen=True)
class Param:
    name: str
    kind: str  # positional | flag | text | body_file | code
    flag: str | None = None
    required: bool = False
    max_length: int = 64


@dataclass(frozen=True)
class ToolSpec:
    name: str
    tier: str
    agent: str
    # The reviewed one-line purpose the model sees. Prose from a registry never
    # reaches this field: only `tools.json` does (#502).
    description: str = ""
    command: str | None = None
    params: tuple[Param, ...] = ()
    # Arguments the catalog pins. They are placed before any caller-supplied one
    # and are not reachable from a tool call, so a tool whose command can disclose
    # secrets can fix the flag that decides how much it prints.
    args: tuple[str, ...] = ()
    # "command" runs an allowlisted CLI; "http" calls one internal service
    # (`service` names it) through the worker, never through the sandbox;
    # "code" hands the source to the sandbox runner's code-mode interpreter.
    transport: str = "command"
    service: str = ""
    # Who wrote the output: "internal" is the tenant's own infrastructure
    # answering (container state, compose files, a write's receipt); "external"
    # carries text third parties chose - PR titles and bodies, diffs, log lines
    # written by HTTP clients, repository descriptions - and is labelled and
    # flagged exactly like web content before it reaches a model (#240).
    content_origin: str = "internal"


def _param(raw: dict[str, Any]) -> Param:
    return Param(
        name=raw["name"],
        kind=raw.get("in", "positional"),
        flag=raw.get("flag"),
        required=bool(raw.get("required", False)),
        max_length=int(raw.get("max_length", 64)),
    )


def load_catalog() -> dict[str, ToolSpec]:
    raw: dict[str, Any] = json.loads(
        resources.files("citadel.policy").joinpath("tools.json").read_text(encoding="utf-8")
    )
    return {
        name: ToolSpec(
            name=name,
            tier=spec["tier"],
            agent=spec["agent"],
            description=str(spec.get("description", "")),
            command=spec.get("command"),
            params=tuple(_param(p) for p in spec.get("params", [])),
            args=tuple(spec.get("args", [])),
            transport=str(spec.get("transport", "command")),
            service=str(spec.get("service", "")),
            content_origin=str(spec.get("content_origin", "internal")),
        )
        for name, spec in raw["tools"].items()
    }
