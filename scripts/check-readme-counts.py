#!/usr/bin/env python3
"""Fail when the README's measured counts no longer describe this tree.

`make up` and the offline suite move the numbers in "What runs today" and
"Verification status": a service moves behind a profile, a health check is
added, a test file is collected. #280 and #420 each shipped a README whose
numbers had drifted, so this gate parses the sentences and compares them with
compose.yaml and a real pytest collection run.

Collection cannot report pass/skip counts, so the gate checks that the README's
pass and skip add up to its collected total: adding or removing a test changes
that total and forces every number to be refreshed. "All healthy" is a claim
about a live host; offline the gate can only check how many services declare a
health check.

Run from the repository root (or through `make docs-check`):

    uv run python scripts/check-readme-counts.py [--print]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVICE_LINE = re.compile(r"^  ([A-Za-z0-9_.-]+):\s*$")


@dataclass
class Service:
    """The three compose fields the README makes claims about."""

    profiled: bool = False
    restart: str = ""
    healthcheck: bool = False


def parse_services(path: Path) -> dict[str, Service]:
    """Read the service table without adding a YAML dependency.

    compose.yaml is indentation-stable: service names sit at two spaces and
    their keys at four. A shape change makes this return no services, which
    fails the gate loudly instead of measuring the wrong thing.
    """
    services: dict[str, Service] = {}
    current: str | None = None
    in_services = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw.startswith("services:"):
            in_services = True
            continue
        if not in_services:
            continue
        if raw[0] not in " \t":
            break
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 2:
            match = SERVICE_LINE.match(raw)
            if match:
                current = match.group(1)
                services[current] = Service()
        elif indent == 4 and current is not None:
            key, _, value = raw.strip().partition(":")
            if key == "profiles":
                services[current].profiled = True
            elif key == "restart":
                services[current].restart = value.strip().strip("\"'")
            elif key == "healthcheck":
                services[current].healthcheck = True
    return services


def collected_tests() -> int:
    """Run pytest's collection only, so the suite is not executed twice."""
    proc = subprocess.run(
        # addopts already carries -q; a second one hides the "N tests collected" line.
        [sys.executable, "-m", "pytest", "--collect-only", "-p", "no:cacheprovider"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    output = proc.stdout + proc.stderr
    match = re.search(r"(\d+) tests? collected", output)
    if proc.returncode != 0 or match is None:
        tail = "\n".join(output.strip().splitlines()[-8:])
        raise SystemExit(f"pytest collection failed (exit {proc.returncode}):\n{tail}")
    return int(match.group(1))


def check(
    label: str, pattern: str, text: str, expected: tuple[int, ...], errors: list[str]
) -> None:
    match = re.search(pattern, text)
    if match is None:
        errors.append(f"{label}: the sentence the gate reads is missing or reworded")
        return
    found = tuple(int(group) for group in match.groups())
    if found != expected:
        errors.append(f"{label}: README says {list(found)}, measured {list(expected)}")


def fail(message: str) -> int:
    print(f"check-readme-counts: {message}", file=sys.stderr)
    print(
        "Refresh the numbers in README.md (or reword the sentence and this gate).",
        file=sys.stderr,
    )
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--print", action="store_true", help="print the measured counts and exit")
    args = parser.parse_args()

    services = parse_services(ROOT / "compose.yaml")
    if not services:
        return fail("compose.yaml: no services parsed; the parser or the file changed shape")

    started = {name: service for name, service in services.items() if not service.profiled}
    one_shots = sum(1 for service in started.values() if service.restart == "no")
    long_running = len(started) - one_shots
    healthchecks = sum(1 for service in started.values() if service.healthcheck)
    collected = collected_tests()

    measured = {
        "compose definitions": len(services),
        "started by make up": len(started),
        "long-running": long_running,
        "one-shot": one_shots,
        "health checks": healthchecks,
        "tests collected": collected,
    }
    if args.print:
        for key, value in measured.items():
            print(f"{key}: {value}")
        return 0

    text = re.sub(r"\s+", " ", (ROOT / "README.md").read_text(encoding="utf-8"))
    errors: list[str] = []
    check(
        "What runs today: make up",
        r"starts the (\d+) Compose definitions without a profile",
        text,
        (len(started),),
        errors,
    )
    check(
        "What runs today: services",
        r"(\d+) services are long-running, (\d+) declare health checks and all (\d+) are healthy",
        text,
        (long_running, healthchecks, healthchecks),
        errors,
    )
    suite = re.search(r"collects (\d+) tests: (\d+) pass and (\d+) skip", text)
    if suite is None:
        errors.append("What runs today: suite: the sentence the gate reads is missing or reworded")
    else:
        said, passed, skipped = (int(group) for group in suite.groups())
        if said != collected:
            errors.append(f"What runs today: suite: README says {said}, measured {collected}")
        if passed + skipped != said:
            errors.append(
                f"What runs today: suite: {passed} pass + {skipped} skip != {said} collected"
            )
    check(
        "Verification status",
        r"(\d+) long-running services, (\d+) with health checks and all (\d+) healthy",
        text,
        (long_running, healthchecks, healthchecks),
        errors,
    )

    if errors:
        return fail("\n".join(errors))
    print(
        f"README counts match: {len(started)} started, {long_running} long-running, "
        f"{healthchecks} health checks, {collected} tests collected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
