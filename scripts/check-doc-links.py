#!/usr/bin/env python3
"""Fail on a relative Markdown link that does not resolve in this tree.

The docs cross-link heavily, so a renamed page or a stale anchor becomes a 404
for the reader while every test stays green. This gate parses each tracked
Markdown file with markdown-it-py (already a dependency for the docs skill, so
no new package), resolves every relative link and image against the file's
directory, and checks that a `#fragment` names a heading in the target.

External URLs are not fetched: the gate proves the tree is internally
consistent, not that GitHub is reachable.

Run from the repository root (or through `make docs-check`):

    uv run python scripts/check-doc-links.py [PATH ...]
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parent.parent
SKIP_PREFIXES = ("http://", "https://", "mailto:", "tel:", "//")
MD = MarkdownIt("commonmark")


def display(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def tracked_markdown() -> list[Path]:
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.md"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return sorted(ROOT.rglob("*.md"))
    return [ROOT / name for name in proc.stdout.split("\0") if name]


def links(markdown: str) -> list[str]:
    found: list[str] = []
    for token in MD.parse(markdown):
        if token.type != "inline":
            continue
        for child in token.children or []:
            if child.type not in {"link_open", "image"}:
                continue
            href = child.attrGet("href" if child.type == "link_open" else "src")
            if href:
                found.append(href)
    return found


def inline_text(token) -> str:
    parts: list[str] = []
    for child in token.children or []:
        if child.type in {"text", "code_inline"}:
            parts.append(child.content)
        elif child.type in {"softbreak", "hardbreak"}:
            parts.append(" ")
    return "".join(parts)


def slugify(text: str) -> str:
    text = re.sub(r"[^\w\- ]", "", text.strip().lower())
    return re.sub(r"\s+", "-", text)


def anchors(markdown: str) -> set[str]:
    """GitHub-style heading ids, with the -1/-2 suffix for repeats."""
    tokens = MD.parse(markdown)
    seen: dict[str, int] = {}
    found: set[str] = set()
    for index, token in enumerate(tokens):
        if token.type != "heading_open":
            continue
        base = slugify(inline_text(tokens[index + 1]))
        count = seen.get(base, 0)
        seen[base] = count + 1
        found.add(base if count == 0 else f"{base}-{count}")
    return found


def has_anchor(source: Path, fragment: str, cache: dict[Path, set[str]]) -> bool:
    if not source.is_file() or source.suffix.lower() != ".md":
        return True
    if source not in cache:
        cache[source] = anchors(source.read_text(encoding="utf-8"))
    return unquote(fragment).lower() in cache[source]


def check_link(source: Path, href: str, cache: dict[Path, set[str]]) -> str | None:
    target = href.strip()
    if not target or target.startswith(SKIP_PREFIXES):
        return None
    if target.startswith("#"):
        fragment = target[1:]
        if not has_anchor(source, fragment, cache):
            return f"{display(source)}: no heading with id '{fragment}'"
        return None
    path_part, _, fragment = target.partition("#")
    path_part = unquote(path_part.split("?", 1)[0])
    if not path_part:
        if not has_anchor(source, fragment, cache):
            return f"{display(source)}: no heading with id '{fragment}'"
        return None
    resolved = (source.parent / path_part).resolve()
    try:
        resolved.relative_to(ROOT)
    except ValueError:
        return f"{display(source)}: {href} escapes the repository"
    if not resolved.exists():
        return f"{display(source)}: {href} -> no such file or directory"
    if fragment and not has_anchor(resolved, fragment, cache):
        return f"{display(source)}: {href} -> no heading with id '{fragment}'"
    return None


def main() -> int:
    args = sys.argv[1:]
    files = [Path(arg).resolve() for arg in args] if args else tracked_markdown()
    cache: dict[Path, set[str]] = {}
    problems: list[str] = []
    for path in files:
        if not path.is_file():
            problems.append(f"{display(path)}: not a file")
            continue
        for href in links(path.read_text(encoding="utf-8")):
            problem = check_link(path, href, cache)
            if problem:
                problems.append(problem)
    if problems:
        print(f"check-doc-links: {len(problems)} broken relative link(s)", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print(f"check-doc-links: {len(files)} Markdown files, every relative link resolves")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
