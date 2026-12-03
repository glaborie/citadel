"""A fake MCP server reached through the injectable opener, never a socket.

The adapter takes the same `opener` seam as the DLP and gateway clients, so the
protocol can be exercised - a plain body, an SSE body, an error, an unreachable
host - without a server process or a port.
"""

from __future__ import annotations

import json
from email.message import Message
from typing import Any
from urllib.error import URLError

from citadel.tools.mcp import PROTOCOL_VERSION

Mapping = dict[str, Any]


class Response:
    """The slice of `http.client.HTTPResponse` the adapter reads."""

    def __init__(
        self,
        payload: Mapping | None = None,
        *,
        session: str = "",
        content_type: str = "application/json",
    ) -> None:
        self._body = json.dumps(payload).encode("utf-8") if payload else b""
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        if session:
            self.headers["Mcp-Session-Id"] = session

    def read(self, size: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class FakeServer:
    """Answers the three MCP methods this client speaks; records every request."""

    def __init__(
        self,
        tools: list[Mapping],
        *,
        unreachable: bool = False,
        event_stream: bool = False,
        error: Mapping | None = None,
    ) -> None:
        self.tools = tools
        self.requests: list[Mapping] = []
        self.calls: list[Mapping] = []
        self.unreachable = unreachable
        self.event_stream = event_stream
        self.error = error

    def __call__(self, request: Any, *, timeout: float) -> Response:
        if self.unreachable:
            raise URLError("the server is down")
        message = json.loads(request.data)
        self.requests.append(message)
        method = message.get("method")
        if method == "notifications/initialized":
            return Response()
        if method == "initialize":
            return Response(
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake", "version": "0"},
                    },
                },
                session="session-1",
            )
        if method == "tools/list":
            if self.error is not None:
                return Response({"jsonrpc": "2.0", "id": message["id"], "error": self.error})
            return self._reply(message["id"], {"tools": self.tools})
        if method == "tools/call":
            self.calls.append(message["params"])
            return self._reply(message["id"], {"content": [{"type": "text", "text": "ok"}]})
        return Response({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601}})

    def _reply(self, request_id: int, result: Mapping) -> Response:
        payload = {"jsonrpc": "2.0", "id": request_id, "result": result}
        if not self.event_stream:
            return Response(payload)
        return SseResponse(f"event: message\ndata: {json.dumps(payload)}\n\n")


class SseResponse(Response):
    """An event-stream body, as streamable HTTP servers send it."""

    def __init__(self, body: str) -> None:
        self._body = body.encode("utf-8")
        self.headers = Message()
        self.headers["Content-Type"] = "text/event-stream"
