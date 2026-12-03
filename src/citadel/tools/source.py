"""A tool source: the one seam between "where a tool is defined" and "who runs it".

ADR-021 decision 1 asks for a tool-source interface and adapters behind it, so a
protocol can be replaced without a worker, a policy rule or a skill pack changing.
The catalog stays the authority on which tools exist: a source may offer a name,
and an offer whose name the catalog does not define is refused by
`citadel.tools.registration` before it is ever advertised.

Two behaviours live here rather than in an adapter, because both are about the
boundary and not the protocol:

- an unavailable source loses that source and nothing else - the run keeps the
  catalog and policy it already had;
- two sources cannot advertise the same name, because a manifest that lists a
  name twice is a name a reader cannot resolve.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class ToolOffer:
    """One accepted tool, as advertised and as policy knows it.

    `name` is what a manifest lists: the source's namespace and the catalog name,
    so two servers offering `inspect_container` cannot shadow each other. `tool`
    is the catalog name, and it is the only name policy authorises.
    """

    name: str
    tool: str
    digest: str


class SourceUnavailable(Exception):
    """The source did not answer. Its offers are absent, the run continues."""


class SourceConflict(ValueError):
    """Two sources advertise one name. A config error, refused rather than merged."""


class SourceRefused(Exception):
    """The source refused the call before anything left: not a registered offer."""


class ToolSource(Protocol):
    """Discovery plus invocation, with no knowledge of MCP or any other protocol."""

    name: str

    def discover(self) -> tuple[ToolOffer, ...]: ...

    def invoke(self, offer: ToolOffer, arguments: Mapping[str, Any]) -> Mapping[str, Any]: ...


def assemble(sources: Iterable[ToolSource]) -> dict[str, ToolOffer]:
    """Every accepted offer, keyed by advertised name, one unavailable source dropped.

    Fail closed means the missing source's tools are not offered; it never means
    the catalog widens, policy is skipped or the run fails where it could answer
    with the sources that did come back.
    """
    offers: dict[str, ToolOffer] = {}
    for source in sources:
        try:
            discovered = source.discover()
        except SourceUnavailable:
            continue
        for offer in discovered:
            if offer.name in offers:
                raise SourceConflict(f"{offer.name} is advertised by more than one source")
            offers[offer.name] = offer
    return offers
