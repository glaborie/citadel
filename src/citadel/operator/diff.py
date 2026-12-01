"""The diff an approver needs, produced by the operator from GitHub.

`open_remediation_pr` opens a PR from an existing branch; the call itself carries
no change, so there is nothing in the arguments to review. The console cannot ask
the caller for the diff - a compromised run would draw what it wanted approved -
so the operator asks GitHub for the comparison of the two branches the pending
approval row names, with its own write token. The caller names the approval, not
the change; this module builds the request and the allowlist sees the argv before
it runs.

GitHub renders the same unified diff a reviewer sees on the pull request
(ADR-009 amendment, issue #90).
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Mapping
from typing import Any, Final

from citadel.tools import CommandDenied, match
from citadel.tools.bounds import DEFAULT_OUTPUT_LIMIT, bound

# The one tool whose approval has a branch pair to compare.
REVIEWABLE: Final = "open_remediation_pr"
# The compare endpoint's diff media type, pinned by this module: the caller
# cannot ask for JSON, a patch or another representation.
ACCEPT_DIFF: Final = "Accept: application/vnd.github.diff"

_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# A branch name, not a path: no `..` (a range separator inside a ref would
# confuse the compare path), no leading `-` (a flag), no trailing slash or dot.
_REF = re.compile(r"^(?!-)(?!.*\.\.)[A-Za-z0-9_.:/-]+$")
# The catalog's own bound for the same branch names; repeated here because this
# module builds the argv without a catalog entry to read it from.
_MAX_NAME = 128


class DiffUnavailable(Exception):
    """The diff cannot be shown; the console says why instead of the arguments."""


def _repo(value: Any) -> str:
    if not isinstance(value, str) or len(value) > _MAX_NAME or not _REPO.match(value):
        raise DiffUnavailable("the approval names no repository the operator can compare")
    owner, name = value.split("/")
    if ".." in value or owner in {".", ".."} or name in {".", ".."}:
        raise DiffUnavailable("the approval names no repository the operator can compare")
    return value


def _ref(label: str, value: Any) -> str:
    if not isinstance(value, str) or len(value) > _MAX_NAME:
        raise DiffUnavailable(
            f"the approval's {label} is not a branch name the operator can compare"
        )
    if not _REF.match(value) or value.endswith(("/", ".")):
        raise DiffUnavailable(
            f"the approval's {label} is not a branch name the operator can compare"
        )
    return value


def compare_argv(arguments: Mapping[str, Any]) -> list[str]:
    """The bounded command that asks GitHub for exactly this branch pair."""
    repo = _repo(arguments.get("repo"))
    base = _ref("base", arguments.get("base"))
    head = _ref("head", arguments.get("head"))
    return ["gh", "api", "-H", ACCEPT_DIFF, f"repos/{repo}/compare/{base}...{head}"]


def review(arguments: Mapping[str, Any]) -> str:
    """The unified diff for the branch pair, bounded; raises `DiffUnavailable`."""
    # shortcut: this is the change at proposal time. A force-push between the
    # approval and /execute is not detected; bind the approved head SHA and
    # verify it at execution when the two must be the same commit.
    command, completed = _compare(arguments)
    if completed.returncode != 0:
        # gh's stderr is not served: it is unexamined text from a third party
        # and this reason is stored and displayed. The exit code is the fact.
        raise DiffUnavailable(
            f"GitHub refused the comparison (gh api exited {completed.returncode})"
        )
    return bound(
        completed.stdout or "",
        limit=int(command.output_limit or DEFAULT_OUTPUT_LIMIT),
    ).text


def _compare(arguments: Mapping[str, Any]) -> tuple[Any, subprocess.CompletedProcess[str]]:
    # Imported here so a reader of this module (the worker) does not build the
    # runner's FastAPI app just to name the tool it reviews.
    from citadel.tools import runner as executor

    argv = compare_argv(arguments)
    try:
        command = match(argv, agent="github")
        completed = executor.run(argv)
    except CommandDenied as exc:
        raise DiffUnavailable(str(exc)) from exc
    except FileNotFoundError as exc:
        raise DiffUnavailable("gh is not available in the operator") from exc
    except subprocess.TimeoutExpired as exc:
        raise DiffUnavailable("GitHub did not answer in time") from exc
    return command, completed
