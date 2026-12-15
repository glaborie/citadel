"""Reading what an index holds, and removing what it should not.

The prune half is covered in `test_knowledge_sync.py`; this is the read that feeds
it. `indexed_chunks` follows a continuation offset, so a collection larger than one
page is the case that matters: a first page that stops the loop would report the
rest of the index as absent, and the next sync would re-ingest it or prune it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from qdrant_client import models

from citadel.retrieval import corpus


class Scroll:
    """A client whose pages are given up front and whose calls are recorded."""

    def __init__(self, *pages: tuple[list[Any], Any]) -> None:
        self.pages = list(pages)
        self.calls: list[dict[str, Any]] = []

    def scroll(self, **kwargs: Any) -> tuple[list[Any], Any]:
        self.calls.append(kwargs)
        return self.pages[len(self.calls) - 1]

    def delete(self, **kwargs: Any) -> None:
        self.calls.append(kwargs)


def chunk(uri: Any, revision: Any = "rev") -> SimpleNamespace:
    return SimpleNamespace(payload={"source_uri": uri, "revision": revision})


def test_every_page_is_read_and_the_keys_are_deduplicated() -> None:
    client = Scroll(
        ([chunk("fs:a.md"), chunk("fs:b.md", "r1")], "next"),
        ([chunk("fs:b.md", "r1"), chunk("fs:c.md")], None),
    )

    assert corpus.indexed_chunks(client, "citadel_lab-a") == [
        ("fs:a.md", "rev"),
        ("fs:b.md", "r1"),
        ("fs:c.md", "rev"),
    ]


def test_the_scroll_is_paged_and_read_without_vectors() -> None:
    """Vectors are the bulk of a point, and this only needs the payload keys."""
    client = Scroll(([chunk("fs:a.md")], "token-1"), ([], None))

    corpus.indexed_chunks(client, "citadel_lab-a")

    assert [call["offset"] for call in client.calls] == [None, "token-1"]
    assert client.calls[0]["with_vectors"] is False
    assert client.calls[0]["with_payload"] is True
    assert client.calls[0]["limit"] == 256
    assert client.calls[0]["collection_name"] == "citadel_lab-a"


def test_a_chunk_without_a_source_or_a_revision_is_skipped() -> None:
    """A half-key cannot be compared, so it must not be read as a match."""
    client = Scroll(
        (
            [
                SimpleNamespace(payload={"source_uri": "fs:a.md"}),
                SimpleNamespace(payload={"revision": "rev"}),
                SimpleNamespace(payload={"source_uri": "", "revision": "rev"}),
                SimpleNamespace(payload={"source_uri": "fs:a.md", "revision": None}),
                SimpleNamespace(payload="not-a-payload"),
                SimpleNamespace(payload=None),
                chunk("fs:kept.md"),
            ],
            None,
        )
    )

    assert corpus.indexed_chunks(client, "citadel_lab-a") == [("fs:kept.md", "rev")]


def test_indexed_sources_names_each_source_once() -> None:
    client = Scroll(
        (
            [chunk("fs:b.md", "r1"), chunk("fs:b.md", "r2"), chunk("fs:a.md")],
            None,
        )
    )

    assert corpus.indexed_sources(client, "citadel_lab-a") == ["fs:a.md", "fs:b.md"]


def test_pruning_a_source_deletes_by_source_uri_and_waits() -> None:
    """The delete has to be committed before the run goes on: it is evidence removal."""
    client = Scroll()

    removed = corpus.prune_sources(client, "citadel_lab-a", ["fs:a.md", "fs:b.md"])

    assert removed == 2
    assert len(client.calls) == 2
    selector = client.calls[0]["points_selector"]
    assert isinstance(selector, models.Filter)
    conditions = [item for item in (selector.must or []) if isinstance(item, models.FieldCondition)]
    (condition,) = conditions
    assert condition.key == "source_uri"
    assert isinstance(condition.match, models.MatchValue)
    assert condition.match.value == "fs:a.md"
    assert client.calls[0]["wait"] is True
    assert client.calls[0]["collection_name"] == "citadel_lab-a"


def test_pruning_nothing_deletes_nothing() -> None:
    client = Scroll()

    assert corpus.prune_sources(client, "citadel_lab-a", []) == 0
    assert client.calls == []
