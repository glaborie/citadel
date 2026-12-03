"""Consume one MCP server's `tools/list`, namespaced and registered, never trusted.

ADR-021 decision 2: consume MCP behind the tool-source seam, with namespaced
assembly, and never expose OmniRoute's admin MCP/A2A surfaces to an agent. The
adapter speaks only JSON-RPC `initialize` / `tools/list` / `tools/call`; it has no
route to any other surface, and the configured URL is checked against OmniRoute's
origin and control-plane path segments at construction time.

The metadata gate is `citadel.tools.registration` and it is not bypassed here: an
entry the catalog does not define, an extra field, or a description that is not
the reviewed one is refused and audited before it can be advertised. Invocation is
audited the same way, with the name and the arguments digest and never the
arguments or the remote text.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Mapping
from itertools import count
from typing import Any, Final
from urllib.parse import urlsplit
from urllib.request import Request

from citadel.hashing import arguments_hash
from citadel.net import open_url
from citadel.policy.catalog import ToolSpec
from citadel.tools.registration import Ledger, register
from citadel.tools.registration import Request as RegistrationRequest
from citadel.tools.source import SourceRefused, SourceUnavailable, ToolOffer

PROTOCOL_VERSION: Final = "2026-06-18"
SOURCE_URL: Final = "CITADEL_MCP_SOURCE_URL"
SOURCE_NAME: Final = "CITADEL_MCP_SOURCE_NAME"
DEFAULT_NAME: Final = "mcp"

SOURCE_UNAVAILABLE: Final = "tool.source_unavailable"
INVOKED: Final = "tool.invocation"
INVOKE_REFUSED: Final = "tool.invocation_refused"
INVOKE_FAILED: Final = "tool.invocation_failed"

# Bounded like every other response this codebase reads: a server that answers
# with a stream is a server that can exhaust the worker.
MAX_BODY: Final = 1_048_576
REASON_LIMIT: Final = 120
CODE_LIMIT: Final = 20
# A namespace travels into an advertised tool name, so it is a token, not prose.
_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
# OmniRoute's admin MCP and A2A surfaces are control-plane endpoints (ADR-006,
# ADR-021 decision 2). These segments appear only there.
_CONTROL_SEGMENTS: Final = frozenset({"admin", "a2a"})


class McpConfigError(ValueError):
    """The configured source is unusable. Loud at start-up, never downgraded."""


class McpUnavailable(SourceUnavailable):
    """The server did not answer, or answered something this client cannot read."""


def check_endpoint(url: str, *, omniroute_url: str = "") -> None:
    """Refuse anything that is not an http(s) MCP endpoint off OmniRoute's origin."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise McpConfigError("the MCP source URL must be http(s) with a host")
    omni = urlsplit(omniroute_url) if omniroute_url else None
    same_origin = omni is not None and bool(omni.netloc) and parts.netloc == omni.netloc
    if same_origin or _control_surface(parts.path):
        raise McpConfigError("the MCP source URL names an admin or A2A surface")


def _control_surface(path: str) -> bool:
    segments = {segment.lower() for segment in path.split("/") if segment}
    return bool(segments & _CONTROL_SEGMENTS) or path.startswith("/.well-known/agent")


def _reason(exc: Exception) -> str:
    """A bounded reason for the ledger: the class, never the remote's own text."""
    return f"{type(exc).__name__}: {str(exc)[:REASON_LIMIT]}"


class McpSource:  # noqa: SC307 - a client's endpoint and pins are constructor state
    """One configured server, its accepted offers, and the calls they allow."""

    def __init__(  # noqa: SC201, SC206 - a constructor is a parameter funnel
        self,
        *,
        name: str,
        url: str,
        tenant_id: str,
        actor_id: str,
        ledger: Ledger,
        pins: dict[str, str] | None = None,
        catalog: dict[str, ToolSpec] | None = None,
        opener: Callable[..., Any] | None = None,
        timeout: float = 10.0,
        omniroute_url: str = "",
    ) -> None:
        if re.fullmatch(_NAME, name) is None:
            raise McpConfigError("the MCP source name must be a lowercase token")
        check_endpoint(url, omniroute_url=omniroute_url)
        self.name = name
        self._url = url
        self._tenant_id = tenant_id
        self._actor_id = actor_id
        self._ledger = ledger
        self._pins = pins
        self._catalog = catalog
        self._opener = opener
        self._timeout = timeout
        self._ids = count(1)
        self._session = ""
        self._initialized = False
        self._offers: tuple[ToolOffer, ...] = ()

    def discover(self) -> tuple[ToolOffer, ...]:  # noqa: SC207 - the cache is what invoke checks
        """The server's entries, each registered, only the accepted ones kept."""
        try:
            listed = self._rpc("tools/list", {})
            entries = listed.get("tools")
            if not isinstance(entries, list):
                raise McpUnavailable("tools/list returned no tool list")
            request = RegistrationRequest(
                tenant_id=self._tenant_id, actor_id=self._actor_id, ledger=self._ledger
            )
            offers = self._offers_from(entries, request)
        except McpUnavailable as exc:
            self._audit(SOURCE_UNAVAILABLE, {"source": self.name, "reason": _reason(exc)})
            raise
        # Cached so `invoke` can refuse an offer this server never advertised.
        self._offers = offers
        return offers

    def _offers_from(
        self, entries: list[Any], request: RegistrationRequest
    ) -> tuple[ToolOffer, ...]:
        accepted = (
            register(entry, request=request, pins=self._pins, catalog=self._catalog)
            for entry in entries
        )
        return tuple(
            ToolOffer(
                name=f"{self.name}/{registered.name}",
                tool=registered.name,
                digest=registered.digest,
            )
            for registered in accepted
            if registered.accepted
        )

    def invoke(self, offer: ToolOffer, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        """Call a tool this source accepted, or refuse before anything leaves."""
        digest = arguments_hash(dict(arguments))
        if offer not in self._offers:
            self._audit(
                INVOKE_REFUSED,
                {"tool": offer.name, "digest": digest, "reason": "not a registered offer"},
            )
            raise SourceRefused(f"{offer.name} is not a registered offer from {self.name}")
        self._audit(INVOKED, {"tool": offer.name, "digest": digest})
        try:
            return self._rpc("tools/call", {"name": offer.tool, "arguments": dict(arguments)})
        except McpUnavailable as exc:
            self._audit(
                INVOKE_FAILED,
                {"tool": offer.name, "digest": digest, "reason": _reason(exc)},
            )
            raise

    def _audit(self, event_type: str, payload: dict[str, Any]) -> None:
        self._ledger.append(
            tenant_id=self._tenant_id,
            event_type=event_type,
            actor_type="agent",
            actor_id=self._actor_id,
            payload=payload,
        )

    def _rpc(self, method: str, params: Mapping[str, Any]) -> Mapping[str, Any]:
        if not self._initialized:
            self._initialize()
        reply = self._post(
            {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": dict(params)}
        )
        error = reply.get("error")
        if error is not None:
            code = error.get("code") if isinstance(error, Mapping) else None
            raise McpUnavailable(f"{method} failed with error code {str(code)[:CODE_LIMIT]}")
        answer = reply.get("result")
        if not isinstance(answer, Mapping):
            raise McpUnavailable(f"{method} returned no result object")
        return answer

    def _initialize(self) -> None:
        reply = self._post(
            {
                "jsonrpc": "2.0",
                "id": next(self._ids),
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "citadel", "version": "0"},
                },
            }
        )
        if not isinstance(reply.get("result"), Mapping):
            raise McpUnavailable("initialize returned no result object")
        # A stateless server sends no session id; the notification is still sent.
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._initialized = True

    def _post(self, message: Mapping[str, Any]) -> Mapping[str, Any]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
        }
        if self._session:
            headers["Mcp-Session-Id"] = self._session
        request = Request(
            self._url,
            data=json.dumps(message).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with open_url(request, timeout=self._timeout, opener=self._opener) as response:
                raw, content_type = _read(response)
                self._session = response.headers.get("Mcp-Session-Id") or self._session
        except OSError as exc:
            raise McpUnavailable(f"the server did not answer: {type(exc).__name__}") from exc
        # A notification may be acknowledged with an empty body.
        if not raw.strip():
            return {}
        return _decode(raw, content_type)


def _read(response: Any) -> tuple[bytes, str]:
    """One capped body and its content type, from any response object."""
    raw = response.read(MAX_BODY + 1)
    if len(raw) > MAX_BODY:
        raise McpUnavailable("the response exceeds the cap")
    return raw, str(response.headers.get_content_type())


def _decode(raw: bytes, content_type: str) -> Mapping[str, Any]:
    """The JSON-RPC message, from a plain body or the last SSE data event."""
    text = raw.decode("utf-8", "replace")
    if content_type == "text/event-stream":
        events = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        if not events:
            raise McpUnavailable("the event stream carried no data event")
        text = events[-1]
    try:
        message = json.loads(text)
    except json.JSONDecodeError as exc:
        raise McpUnavailable("the response is not JSON") from exc
    if not isinstance(message, dict):
        raise McpUnavailable("the response is not a JSON object")
    return message


def from_env(
    *,
    ledger: Ledger,
    tenant_id: str,
    actor_id: str,
    opener: Callable[..., Any] | None = None,
) -> McpSource | None:
    """The one configured server, or None. An unset URL means no MCP source."""
    url = os.environ.get(SOURCE_URL, "").strip()
    if not url:
        return None
    name = os.environ.get(SOURCE_NAME, "").strip() or DEFAULT_NAME
    return McpSource(
        name=name,
        url=url,
        tenant_id=tenant_id,
        actor_id=actor_id,
        ledger=ledger,
        opener=opener,
        omniroute_url=os.environ.get("OMNIROUTE_URL", ""),
    )
