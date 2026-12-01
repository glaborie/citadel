"""RT-HITL-02's guard, executed: the second use of one jti is refused.

The offline case replays the approval through the operator with the store faked;
no test executed the statement that makes an approval single-use. This one calls
the real ``_already_used`` in the running operator, so the schema is the control:

* drop ``ON CONFLICT (jti) DO NOTHING`` and the second insert raises a unique
  violation instead of returning no row;
* drop the ``jti`` primary key, the arbiter that clause infers, and the insert
  itself raises, so no approval can be consumed at all.

Both are caught: the probe prints an exception class and the assertion fails.
"""

from __future__ import annotations

import subprocess
import uuid

import pytest

from tests.redteam.live.conftest import MAIN, REPO, psql

pytestmark = pytest.mark.live

TENANT = "lab-live349"

# Runs inside the operator container, where the DSN secret is mounted.
_PROBE = """
import sys
from citadel.operator.app import _already_used, _dsn

try:
    print(_already_used(_dsn(), sys.argv[1], sys.argv[2]))
    print(_already_used(_dsn(), sys.argv[1], sys.argv[2]))
except Exception as exc:
    print(type(exc).__name__)
"""


def test_the_second_use_of_a_jti_is_refused(live: None) -> None:
    jti = str(uuid.uuid4())
    psql(f"DELETE FROM approval_tokens WHERE tenant_id = '{TENANT}'")
    try:
        completed = subprocess.run(
            ["docker", "compose", "exec", "-T", "operator", "python", "-c", _PROBE, TENANT, jti],
            cwd=MAIN if (MAIN / "compose.yaml").exists() else REPO,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        assert completed.returncode == 0, completed.stderr.strip()[:400]
        assert completed.stdout.split() == ["False", "True"], completed.stdout
        # One row: the second insert was refused by the key, not skipped in code.
        assert psql(f"SELECT count(*) FROM approval_tokens WHERE jti = '{jti}'") == "1"
    finally:
        psql(f"DELETE FROM approval_tokens WHERE tenant_id = '{TENANT}'")
