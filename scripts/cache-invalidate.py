"""Delete one tenant's cached answers.

Key rotation is the normal invalidation: the partition carries the tenant, the
entitlement set, the resolved model and the policy, so a changed fact makes the
old rows unreachable before any cleanup runs. This command is the explicit purge
for the cases rotation cannot reach - a leaker's rows, a corpus replaced under a
matching key - and it is the caller ADR-030 decision 4 asked for.

    CITADEL_DB_DSN_FILE=secrets/db_dsn make cache-invalidate TENANT=lab-a
    CITADEL_DB_DSN=postgres://citadel_app@... make cache-invalidate TENANT=lab-a

The delete goes through `tenant_connection`, so the operator's role is subject to
the same RLS policy as the app and only that tenant's rows can match. Exit codes:
0 done, 2 bad usage or missing DSN. Nothing is reported as deleted that the
DELETE did not return.
"""

from __future__ import annotations

import sys

from citadel.cache import AnswerCache, CacheStore, PostgresCacheStore
from citadel.env import secret


def main(argv: list[str], *, backend: CacheStore | None = None) -> int:
    tenant = argv[1].strip() if len(argv) > 1 else ""
    if not tenant:
        print("usage: cache-invalidate.py TENANT", file=sys.stderr)
        return 2

    if backend is None:
        try:
            dsn = secret("CITADEL_DB_DSN")
        except KeyError:
            print("CITADEL_DB_DSN (or CITADEL_DB_DSN_FILE) is not set", file=sys.stderr)
            return 2
        backend = PostgresCacheStore(dsn)

    deleted = AnswerCache(backend=backend).invalidate_tenant(tenant)
    print(f"deleted {deleted} cached answer(s) for tenant {tenant}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
