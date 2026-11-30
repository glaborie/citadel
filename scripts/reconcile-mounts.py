#!/usr/bin/env python3
"""Recreate the project's containers when they were created from another checkout.

Compose resolves a relative file secret (`secrets/db_dsn` and friends) against
the directory it runs in and stores the resolved path in the container. A stack
started in a worktree therefore keeps that worktree's paths, and once the tree
is pruned, starting those containers fails at container init with ENOENT on the
bind source. `docker compose up` aborts on the first one, so the rest of the
stack never starts either (issue #271).

This retires the containers that would fail — created elsewhere and not running
— so compose recreates them from this checkout, and every running container that
still bind-mounts another checkout's file secret. A mounted secret is live data,
not a path that resolves once: the container keeps presenting that checkout's
token, while this checkout's `up` rewrote its own, so the check that reads the
store answers 401. A running container with no such mount is left alone.

    scripts/reconcile-mounts.py [--dry-run]
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

WORKING_DIR = "com.docker.compose.project.working_dir"
SERVICE = "com.docker.compose.service"


def _docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"docker {' '.join(args)} failed: {done.stderr.strip()}")
    return done.stdout


def _labels(container: dict[str, Any]) -> dict[str, str]:
    return (container.get("Config") or {}).get("Labels") or {}


def _keeps_another_checkouts_secrets(container: dict[str, Any], created_in: str) -> bool:
    """True when a running container still reads a file secret from `created_in`."""
    secrets = Path(created_in) / "secrets"
    for mount in container.get("Mounts") or []:
        if mount.get("Type") != "bind":
            continue
        source = Path(str(mount.get("Source", "")))
        if source.parent == secrets:
            return True
    return False


def stale_containers(items: list[dict[str, Any]], here: Path) -> list[dict[str, Any]]:
    """Containers that cannot be started from `here`, because their mounts point
    at a directory that no longer holds this checkout's secrets, and running ones
    whose secrets still are another checkout's."""
    stale: list[dict[str, Any]] = []
    for container in items:
        created_in = _labels(container).get(WORKING_DIR) or ""
        if created_in and Path(created_in).is_dir() and Path(created_in).resolve() == here:
            continue
        if (container.get("State") or {}).get("Running") and not (
            created_in and _keeps_another_checkouts_secrets(container, created_in)
        ):
            # The mount already resolved; a restart would be a recreation.
            continue
        stale.append(container)
    return stale


def main(argv: list[str]) -> int:
    dry_run = "--dry-run" in argv[1:]
    here = Path.cwd().resolve()
    ids = _docker("compose", "ps", "-aq").split()
    if not ids:
        return 0
    items = json.loads(_docker("inspect", *ids))
    for container in stale_containers(items, here):
        name = str(container.get("Name", "")).lstrip("/")
        labels = _labels(container)
        created_in = labels.get(WORKING_DIR) or "an unknown directory"
        if dry_run:
            print(f"{name}: would recreate (created in {created_in})")
            continue
        _docker("compose", "rm", "-sf", labels[SERVICE])
        print(f"{name}: removed, compose will recreate it (created in {created_in})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
