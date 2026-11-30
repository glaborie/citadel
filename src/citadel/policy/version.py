"""The versioned inputs a cache partition is keyed on, and the model pin.

`policy_version` is the model OpenFGA actually loads: changing an allow/deny
relation changes the digest, so no entry from the old model can be served.
`tool_context_version` is the tool catalog the prompt pack is assembled from:
changing an allowlisted tool, its tier or its arguments changes the digest.

Computing them from files instead of a hand-bumped string means a policy change
cannot be forgotten at deploy time. The path candidates cover the repository and
the image (`/app/policy`); if neither is readable the caller treats the cache as
unavailable rather than inventing a version.

`pinned_model` is the other half of provenance (ADR-030 decision 3). An alias is
cacheable only when a versioned map says which concrete model it calls, because
the gateway reports `model: "auto"` for a combo and names no member. The map is
read per step rather than cached: it is about a kilobyte, and a stale pin is
exactly the mismatch the pin exists to catch. An unreadable or malformed map is
uncacheable, never an error - the run keeps working with the cache off.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Final

POLICY_MODEL: Final = "/app/policy/model.json"
# A combo reports this name whatever member answered it, so it proves nothing.
COMBO_REPORTED_MODEL: Final = "auto"


class VersionUnavailable(RuntimeError):
    """The versioned artefact cannot be read, so a partition key is unsafe."""


@dataclass(frozen=True)
class PinnedModel:
    """One alias resolved to the model it will call, and the name it must report."""

    alias: str
    request: str
    reports: str


@lru_cache(maxsize=1)
def policy_version() -> str:
    path = _policy_model_path()
    try:
        material = path.read_bytes()
    except OSError as exc:
        raise VersionUnavailable(f"policy model unreadable: {path}") from exc
    return "sha256:" + hashlib.sha256(material).hexdigest()


@lru_cache(maxsize=1)
def tool_context_version() -> str:
    try:
        material = resources.files("citadel.policy").joinpath("tools.json").read_bytes()
    except OSError as exc:
        raise VersionUnavailable("tool catalog unreadable") from exc
    return "sha256:" + hashlib.sha256(material).hexdigest()


def pinned_model(alias: str) -> PinnedModel | None:
    """The concrete model an alias is pinned to, or None when it may not be cached.

    The pin is authority and the gateway is evidence: `request` is the id Citadel
    sends, `reports` is the name that must come back. A combo, an unknown name, a
    malformed entry and an unreadable map all resolve to None, which turns the
    cache off for that call instead of failing the run or guessing a version.
    """
    entry = _alias_map().get(alias)
    if not isinstance(entry, dict):
        return None
    request = entry.get("request")
    reports = entry.get("reports")
    if not isinstance(request, str) or not isinstance(reports, str):
        return None
    request, reports = request.strip(), reports.strip()
    if not request or not reports or reports == COMBO_REPORTED_MODEL:
        return None
    return PinnedModel(alias=alias, request=request, reports=reports)


def _alias_map() -> dict[str, Any]:
    path = os.environ.get("CITADEL_MODEL_ALIASES", "").strip()
    try:
        if path:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        else:
            raw = json.loads(
                resources.files("citadel.policy")
                .joinpath("model_aliases.json")
                .read_text(encoding="utf-8")
            )
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    aliases = raw.get("aliases")
    return dict(aliases) if isinstance(aliases, dict) else {}


def _policy_model_path() -> Path:
    candidates = [
        os.environ.get("CITADEL_POLICY_MODEL", ""),
        POLICY_MODEL,
        str(Path(__file__).resolve().parents[3] / "policy" / "model.json"),
    ]
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate)
        if path.is_file():
            return path
    raise VersionUnavailable("no policy model file found")
