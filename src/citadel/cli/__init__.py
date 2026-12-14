"""One CLI for humans and agents: `citadel <verb>`.

The contract every subcommand keeps is in ADR-026 — `--json` for one machine-readable
document, exit codes that separate failure from refusal from unavailability, no prompts,
no credentials on stdout, and a hint attached to every failure.
"""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING

from citadel.cli.console import (
    EXIT_FAILED,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_UNAVAILABLE,
    EXIT_USAGE,
    emit,
)

if TYPE_CHECKING:
    from collections.abc import Sequence


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="citadel",
        description="Operate a Citadel deployment: check it, run it, read what it recorded.",
    )
    parser.add_argument("--version", action="version", version="citadel (see pyproject.toml)")
    commands = parser.add_subparsers(dest="command", metavar="<command>")

    doctor = commands.add_parser("doctor", help="report whether each dependency answers")
    doctor.add_argument("--json", action="store_true", help="one document, nothing else")
    doctor.set_defaults(handler="doctor")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_USAGE

    if args.handler == "doctor":
        from citadel.cli.doctor import run

        return run(as_json=args.json)

    parser.error(f"unknown command {args.command!r}")  # exits 2, the usage code
    return EXIT_USAGE


__all__ = [
    "EXIT_FAILED",
    "EXIT_OK",
    "EXIT_REFUSED",
    "EXIT_UNAVAILABLE",
    "EXIT_USAGE",
    "emit",
    "main",
]
