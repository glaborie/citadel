"""Secrets from a mounted file, not from the container environment.

The Docker API exposes every container's environment to anything that can reach
the socket proxy, so a secret in `Config.Env` is readable by the sandbox. A
Compose secret is mounted as a file and named by `<NAME>_FILE`; the bare
variable stays as the local-development fallback.
"""

from __future__ import annotations

import os
from pathlib import Path


def secret(name: str) -> str:
    """Return the value named by `<NAME>_FILE`, else `NAME`, else fail."""
    path = os.environ.get(f"{name}_FILE")
    if path:
        return Path(path).read_text(encoding="ascii").strip()
    value = os.environ.get(name)
    if not value:
        raise KeyError(name)
    return value


def optional_secret(name: str) -> str:
    """Like `secret`, but an unset optional value is the empty string."""
    try:
        return secret(name)
    except KeyError:
        return ""


def bearer_header(name: str) -> dict[str, str]:
    """A mounted token as a bearer `Authorization` header, or no header.

    The empty case belongs here with the loader: a caller that forgot it would
    send `Bearer ` and turn a missing key into a 401 that reads like a wrong one.
    """
    token = optional_secret(name)
    return {"Authorization": f"Bearer {token}"} if token else {}
