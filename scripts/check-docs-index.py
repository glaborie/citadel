#!/usr/bin/env python3
"""Fail on a docs page that has no row in docs/README.md.

docs/README.md is the index of `docs/` and says so: "adding a page means adding
a row here; a page that is not here is a note, not documentation." This gate
holds that sentence to the tree, so a new page cannot merge unindexed.

A page is covered when docs/README.md links it directly, when the index links
its directory (`implementation-notes/`), or when an index page in that
directory - one the index links - links it. The last case is how the ADRs are
covered: the index has one row for `adr/ADR-Index.md`, and that page rows each
ADR.

Run from the repository root (or through `make docs-check`):

    uv run python scripts/check-docs-index.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "docs" / "README.md"
SKIP_PREFIXES = ("#", "http://", "https://", "mailto:", "tel:", "//")
MD = MarkdownIt("commonmark")


def display(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def docs_pages() -> list[Path]:
    """Every tracked Markdown page under docs/, including the index itself."""
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--", "docs/"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        names = [str(path.relative_to(ROOT)) for path in sorted((ROOT / "docs").rglob("*.md"))]
    else:
        names = [name for name in proc.stdout.split("\0") if name.endswith(".md")]
    return [ROOT / name for name in names]


def links(markdown: str) -> list[str]:
    found: list[str] = []
    for token in MD.parse(markdown):
        if token.type != "inline":
            continue
        for child in token.children or []:
            if child.type != "link_open":
                continue
            href = child.attrGet("href")
            if href:
                found.append(href)
    return found


def resolve(source: Path, href: str) -> Path | None:
    """The on-disk target of a relative link, or None if it leaves the tree."""
    target = href.strip()
    if not target or target.startswith(SKIP_PREFIXES):
        return None
    path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
    if not path_part:
        return None
    resolved = (source.parent / path_part).resolve()
    try:
        resolved.relative_to(ROOT)
    except ValueError:
        return None
    return resolved


def is_index_page(path: Path) -> bool:
    """A page whose job is to row the rest of its directory."""
    name = path.name.lower()
    return name == "readme.md" or path.stem.lower().endswith("index")


def main() -> int:
    if not INDEX.is_file():
        print(f"check-docs-index: {display(INDEX)} is missing", file=sys.stderr)
        return 1

    direct: set[Path] = set()
    directories: set[Path] = set()
    for href in links(INDEX.read_text(encoding="utf-8")):
        resolved = resolve(INDEX, href)
        if resolved is None:
            continue
        if resolved.is_dir() or href.strip().endswith("/"):
            directories.add(resolved)
        elif resolved.is_file():
            direct.add(resolved)

    covered = set(direct)
    for page in sorted(direct):
        if page.suffix == ".md" and is_index_page(page):
            for href in links(page.read_text(encoding="utf-8")):
                child = resolve(page, href)
                if child is not None and child.is_file():
                    covered.add(child)

    pages = [page for page in docs_pages() if page != INDEX]
    uncovered = [
        page
        for page in pages
        if page not in covered and not any(directory in page.parents for directory in directories)
    ]
    if uncovered:
        print(
            f"check-docs-index: {len(uncovered)} docs page(s) have no row in docs/README.md",
            file=sys.stderr,
        )
        for page in sorted(uncovered):
            print(f"  {display(page)}", file=sys.stderr)
        print(
            "Add a row to docs/README.md, or row the page in its directory's index.",
            file=sys.stderr,
        )
        return 1

    print(f"check-docs-index: {len(pages)} docs pages, each has a row in docs/README.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
