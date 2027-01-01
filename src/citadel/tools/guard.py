"""The shared HTTP DLP guard for the tool runner and the operator.

Both services must turn a refusal into the same 403/503 shape. The operator also
copies the refusal into the audit ledger through `on_block`; the runner has no
ledger to write to and passes nothing.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any, Final

from fastapi import HTTPException

from citadel import dlp

DLP_URL: Final = os.environ.get("CITADEL_DLP_URL", "http://presidio:3000")


def guard(
    text: str,
    *,
    surface: str,
    on_block: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[str, dict[str, Any]]:
    """DLP for one surface. Refuses rather than serving unchecked text."""
    try:
        return dlp.gate(text, surface=surface, analyzer_url=DLP_URL)
    except dlp.DlpBlocked as exc:
        if on_block is not None:
            on_block(exc.report)
        raise HTTPException(
            status_code=exc.status, detail={"reason": exc.reason, "dlp": [exc.report]}
        ) from exc
