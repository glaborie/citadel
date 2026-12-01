"""The ACL tag set a subject holds, and the digest both seams key on (ADR-030).

One value, two consumers: retrieval filters on the tags and the answer cache
partitions on `filter_set_hash`. Keeping them in one module is the point. The
submitter's Keycloak roles used to reach the cache key while retrieval filtered
on tags, and a partition built from one notion of entitlement while the search
used the other is the leak ADR-030 removes.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

from citadel.retrieval.errors import QueryRefused


@dataclass(frozen=True)
class Entitlements:
    """The ACL tags a subject holds, and the digest the audit event records."""

    tags: tuple[str, ...]

    @classmethod
    def for_tenant(cls, tenant_id: str, *, documents: Sequence[str] = ()) -> Entitlements:
        # Imported here: ingest owns the collection naming, and importing it at
        # module level would make entitlements depend on the vector store.
        from citadel.retrieval.ingest import collection_name

        collection_name(tenant_id)  # refuse a tenant that cannot name a collection
        tags = {f"tenant:{tenant_id}", *(f"doc:{uri}" for uri in documents)}
        return cls(tags=tuple(sorted(tags)))

    @classmethod
    def for_run(cls, tags: Sequence[str], tenant_id: str) -> Entitlements:
        """The run's frozen set: what it was submitted with, else the tenant's own.

        A set that does not carry this tenant's tag is refused here, so the
        retrieval filter and the cache partition refuse together instead of
        partitioning on a set search would not honour.
        """
        if not tags:
            return cls.for_tenant(tenant_id)
        resolved = cls(tags=tuple(sorted(set(tags))))
        if f"tenant:{tenant_id}" not in resolved.tags:
            raise QueryRefused("the entitlement set does not belong to this tenant")
        return resolved

    @property
    def filter_set_hash(self) -> str:
        """Order-insensitive: the set, not the list, decides the partition."""
        material = "\n".join(sorted(self.tags)).encode()
        return "sha256:" + hashlib.sha256(material).hexdigest()
