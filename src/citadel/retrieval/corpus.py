"""Keeping a tenant's index equal to its corpus.

Upsert alone makes ingest idempotent in content and additive in membership: a document deleted
from `knowledge/` keeps its chunks, and a document that changed keeps its old revision. Both stay
served as evidence. These functions are the missing half - what is indexed, what should be, and
the difference.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Final

from qdrant_client import models

FS_PREFIX: Final = "fs:"


def stale_sources(indexed: Iterable[str], corpus: Iterable[str]) -> list[str]:
    """Sources in the index that this corpus no longer contains.

    A corpus is a set; an index built by upsert alone is a union. `knowledge/live-run-183.md`
    was ingested, deleted, and then served for two nights as evidence for a host that has no
    `checkout-api` - idempotent upsert keeps content honest and membership wrong.

    Only filesystem sources are considered. A repository-backed source is the responsibility of
    the repository run that owns it, and deleting it because a directory walk did not see it
    would turn a partial run into data loss.
    """
    present = set(corpus)
    return sorted({uri for uri in indexed if uri.startswith(FS_PREFIX) and uri not in present})


def _chunk_key(payload: Any) -> tuple[str, str] | None:  # noqa: ANN401 - a Qdrant payload
    """`(source_uri, revision)` from a chunk payload, or None when either is missing."""
    if not isinstance(payload, dict):
        return None
    uri, rev = payload.get("source_uri"), payload.get("revision")
    if not isinstance(uri, str) or not uri:
        return None
    if not isinstance(rev, str) or not rev:
        return None
    return uri, rev


def indexed_chunks(  # noqa: ANN401 - QdrantClient
    client: Any, collection: str
) -> list[tuple[str, str]]:
    """Every `(source_uri, revision)` in the collection, read without vectors."""
    seen: set[tuple[str, str]] = set()
    offset: Any = None
    while True:
        points, offset = client.scroll(
            collection_name=collection,
            limit=256,
            offset=offset,
            with_payload=True,
            with_vectors=False,
        )
        for point in points:
            key = _chunk_key(point.payload)
            if key is not None:
                seen.add(key)
        if offset is None:
            return sorted(seen)


def indexed_sources(client: Any, collection: str) -> list[str]:  # noqa: ANN401 - QdrantClient
    """Every distinct `source_uri` in the collection, read without vectors."""
    return sorted({uri for uri, _ in indexed_chunks(client, collection)})


def stale_revisions(
    indexed: Iterable[tuple[str, str]], current: Mapping[str, str]
) -> list[tuple[str, str]]:
    """Revisions of a source the corpus still has, but at superseded content.

    `stale_sources` covers a document that is gone. This covers the other half: a document that
    changed is still in the corpus, so its old chunks survive every prune and stay candidates for
    retrieval. The host inventory is regenerated on each sync, so without this every sync left
    another full copy whose statuses were already wrong.

    Only filesystem sources are considered, for the same reason as `stale_sources`: a repo source
    belongs to the run that ingested it.
    """
    return sorted(
        (uri, rev)
        for uri, rev in indexed
        if uri.startswith(FS_PREFIX) and uri in current and current[uri] != rev
    )


def prune_sources(client: Any, collection: str, sources: Iterable[str]) -> int:  # noqa: ANN401
    """Delete every chunk of the given sources. Returns the number of sources removed."""
    removed = 0
    for uri in sources:
        selector = models.Filter(
            must=[models.FieldCondition(key="source_uri", match=models.MatchValue(value=uri))]
        )
        client.delete(collection_name=collection, points_selector=selector, wait=True)
        print(f"  pruned {uri}")
        removed += 1
    return removed


def prune_revisions(
    client: Any,  # noqa: ANN401 - QdrantClient
    collection: str,
    revisions: Iterable[tuple[str, str]],
) -> int:
    """Delete the chunks of exactly these `(source_uri, revision)` pairs.

    Returns the number of revisions removed, not chunks: the caller reports documents, as prune
    does, so the two lines read the same way.
    """
    removed = 0
    for uri, rev in revisions:
        selector = models.Filter(
            must=[
                models.FieldCondition(key="source_uri", match=models.MatchValue(value=uri)),
                models.FieldCondition(key="revision", match=models.MatchValue(value=rev)),
            ]
        )
        client.delete(collection_name=collection, points_selector=selector, wait=True)
        print(f"  pruned {uri} at revision {rev[:12]}")
        removed += 1
    return removed
