"""The identity of a knowledge document in the policy store.

OpenFGA object ids may not contain `:` or `@`, and a corpus URI does
(`fs:runbooks/x.md`, `gh:repo@main:docs/x.md`). The id is therefore the URI
base64url-encoded, which is legal, lossless and reversible; the tag the chunks
carry stays `doc:<uri>`, so the two never have to be decoded by a reader of the
ledger.

Measured on the live store: `document:fs:runbooks/x.md` is refused with
`invalid 'object' field format`, `document:fs/runbooks/x.md` is accepted, and
`document:gh/repo@main:path/x.md` is refused on the `@`.
"""

from __future__ import annotations

import base64
from typing import Final

PREFIX: Final = "document:"


def object_id(uri: str) -> str:
    """The OpenFGA object for one corpus URI."""
    encoded = base64.urlsafe_b64encode(uri.encode("utf-8")).decode("ascii").rstrip("=")
    return f"{PREFIX}{encoded}"


def uri_of(object_name: str) -> str:
    """The corpus URI an object names, so it can become a `doc:` tag."""
    encoded = object_name.removeprefix(PREFIX)
    padded = encoded + "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
