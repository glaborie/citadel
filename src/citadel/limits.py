"""Caps on the free-form fields a caller controls.

An approval reason and a tool call's arguments are serialised, sent to the DLP
detector, hashed and written to the append-only ledger. Each of those costs
grows with the text, so the size is refused while the request body is parsed -
before any of them happens - rather than discovered by the detector.
"""

from __future__ import annotations

import json
from typing import Annotated, Any, Final

from pydantic import AfterValidator

# A reviewer's note is a sentence or two. 4096 characters leaves room to quote
# the incident while keeping one ledger row bounded.
MAX_REASON_CHARS: Final = 4096

# One tool call's arguments, serialised as UTF-8 JSON. The largest legitimate
# field is a pull-request body (4000 characters, see `citadel.tools.pr_text`);
# 64 KiB is the transport ceiling for everything else a caller may add.
MAX_ARGUMENTS_BYTES: Final = 64 * 1024


def arguments_size(arguments: dict[str, Any]) -> int:
    """The UTF-8 size of the JSON this deployment would serialise and gate."""
    return len(json.dumps(arguments, ensure_ascii=False).encode("utf-8"))


def _bounded_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    size = arguments_size(arguments)
    if size > MAX_ARGUMENTS_BYTES:
        raise ValueError(
            f"arguments are {size} bytes; the limit is {MAX_ARGUMENTS_BYTES} bytes"
        )
    return arguments


# A request model annotates its arguments field with this: the cap applies
# before the handler runs, and therefore before DLP, the ledger or a signal.
BoundedArguments = Annotated[dict[str, Any], AfterValidator(_bounded_arguments)]
