"""The versioned inputs a cache partition is keyed on, and the model pin.

`policy_version` is the model OpenFGA actually loads: changing an allow/deny
relation changes the digest, so no entry from the old model can be served.
`tool_context_version` is the tool catalog the prompt pack is assembled from:
changing an allowlisted tool, its tier or its arguments changes the digest.

Computing them from files instead of a hand-bumped string means a policy change
cannot be forgotten at deploy time. The path candidates cover the repository and
the image (`/app/policy`); if neither is readable the caller treats the cache as
unavailable rather than inventing a version.

`authorization_model_id` is the model OpenFGA enforces right now, read over the
same authenticated HTTP surface `citadel.policy.drift` uses and held for a
stated staleness window. A schema rewrite that leaves `policy/model.json`
untouched still rotates the partition, and a read that fails raises
`VersionUnavailable`, which the caller turns into a miss (ADR-030 decision 4).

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
import threading
import time
from dataclasses import dataclass
from functools import lru_cache

# Python 3.12+ target; the python37 compatibility rule does not apply.
# nosemgrep: python.lang.compatibility.python37.python37-compatibility-importlib2
from importlib import resources
from pathlib import Path
from typing import Any, Final
from urllib.request import Request

from citadel.env import bearer_header
from citadel.net import open_url
from citadel.policy.openfga import TOKEN_ENV

POLICY_MODEL: Final = "/app/policy/model.json"
# A combo reports this name whatever member answered it, so it proves nothing.
COMBO_REPORTED_MODEL: Final = "auto"
# How long one worker process may key on a model OpenFGA has already replaced.
# Measured on the local stack (2026-11-30): the store list and the model read
# take 4-8 ms warm against a 2 s timeout, so the window is about staleness, not
# cost. A schema swap rotates partitions within it (ADR-030 phase 3).
AUTHZ_MODEL_TTL_SECONDS: Final = 60
AUTHZ_MODEL_TIMEOUT_SECONDS: Final = 2.0

_model_id: tuple[float, str] | None = None
_model_id_lock = threading.Lock()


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


def authorization_model_id(*, opener: Any = None) -> str:
    """The OpenFGA model the store enforces, held for `AUTHZ_MODEL_TTL_SECONDS`.

    The id, not the file digest: a model written through the API rotates the
    partition even when `policy/model.json` did not change. Every failure raises
    `VersionUnavailable` and is never cached, so the caller can treat the key as
    uncacheable and try again on the next step (ADR-030 decision 4).
    """
    global _model_id
    api_url = os.environ.get("OPENFGA_API_URL", "http://openfga:8080").rstrip("/")
    store_name = os.environ.get("OPENFGA_STORE_NAME", "citadel")
    now = time.monotonic()
    with _model_id_lock:
        cached = _model_id
        if cached is not None and now - cached[0] < AUTHZ_MODEL_TTL_SECONDS:
            return cached[1]
        model_id = _fetch_authorization_model_id(api_url, store_name, opener)
        _model_id = (time.monotonic(), model_id)
        return model_id


def _fetch_authorization_model_id(api_url: str, store_name: str, opener: Any) -> str:
    store_id = _store_id(api_url, store_name, opener)
    page = _get_json(f"{api_url}/stores/{store_id}/authorization-models?page_size=1", opener)
    models = page.get("authorization_models")
    first = models[0] if isinstance(models, list) and models else None
    model_id = first.get("id") if isinstance(first, dict) else None
    if not isinstance(model_id, str) or not model_id:
        raise VersionUnavailable("the store holds no authorization model")
    return model_id


def _store_id(api_url: str, store_name: str, opener: Any) -> str:
    explicit = os.environ.get("OPENFGA_STORE_ID", "").strip()
    if explicit:
        return explicit
    page = _get_json(f"{api_url}/stores?page_size=100", opener)
    stores = page.get("stores")
    for store in stores if isinstance(stores, list) else []:
        if isinstance(store, dict) and store.get("name") == store_name:
            store_id = store.get("id")
            if isinstance(store_id, str) and store_id:
                return store_id
    raise VersionUnavailable(f"openfga store {store_name!r} does not exist")


def _get_json(url: str, opener: Any) -> dict[str, Any]:
    request = Request(url, headers={"Accept": "application/json", **bearer_header(TOKEN_ENV)})
    try:
        with open_url(request, timeout=AUTHZ_MODEL_TIMEOUT_SECONDS, opener=opener) as response:
            page = json.loads(response.read())
    except (OSError, ValueError) as exc:
        raise VersionUnavailable(f"openfga unreachable: {exc}") from exc
    if not isinstance(page, dict):
        raise VersionUnavailable("openfga answered something other than an object")
    return page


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
