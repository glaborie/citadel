"""Record the two-node planned run's history so a test can replay it later.

`tests/test_planned_run.py` replays `tests/fixtures/planned_run_history.json` against
the workflow as it is today, so a change to the commands a run schedules — a reordered
node, a changed child workflow id — fails in the fast suite instead of at a worker
restart (ADR-032 verification item 3). Re-record after an intended change:

    uv run python scripts/record-plan-history.py
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from tests.test_planned_run import INDEPENDENT, run

FIXTURE = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "planned_run_history.json"
# The host and clock the recording ran on are not part of what is being proven, and a
# diff of them would be noise on every re-record.
_VOLATILE = frozenset({"identity"})


def _scrub(node: object) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _VOLATILE and isinstance(value, str):
                node[key] = "replay"
            else:
                _scrub(value)
    elif isinstance(node, list):
        for value in node:
            _scrub(value)


def main() -> None:
    _, script = asyncio.run(run(nodes=INDEPENDENT))
    assert script.history is not None
    data = json.loads(script.history.to_json())
    _scrub(data)
    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"recorded {len(data['events'])} events to {FIXTURE}")


if __name__ == "__main__":
    main()
