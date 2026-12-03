"""Code mode: a Python interpreter that cannot become a shell (#471).

The cases are the milestone's exit list: host file, Docker socket, outbound
socket, ambient secret, denied import, and the two bounds. Each one asserts the
refusal, not a quieter success. The last test proves the module is reachable from
the sandbox runner and from nowhere else in `src/`.
"""

from __future__ import annotations

import ast
import os
import time
from pathlib import Path

import pytest

from citadel.policy import load_catalog
from citadel.tools import CommandDenied, build_argv, codemode

SRC = Path(__file__).parents[1] / "src"

SECRET = "ghp_" + "A1b2" * 8


def test_safe_stdlib_arithmetic_runs() -> None:
    result = codemode.run("import json\nprint(json.dumps({'answer': 6 * 7}))")

    assert result.exit_code == 0
    assert result.stdout == '{"answer": 42}\n'
    assert result.stderr == ""
    assert result.timed_out is False


def test_the_host_filesystem_is_refused() -> None:
    result = codemode.run("print(open('/etc/passwd').read())")

    assert result.exit_code != 0
    assert "passwd" not in result.stdout
    assert "open" in result.stderr


def test_a_docker_socket_cannot_be_opened() -> None:
    result = codemode.run("print(open('/var/run/docker.sock').read())")

    assert result.exit_code != 0
    assert "docker.sock" not in result.stdout
    assert "open" in result.stderr


def test_the_posix_module_from_the_object_graph_still_hits_the_audit_hook() -> None:
    """`fractions` leaks its `sys` global; the hook, not the import list, is the fence."""
    result = codemode.run(
        "import fractions\n"
        "posix = fractions.sys.modules['posix']\n"
        "print(posix.open('/etc/passwd', 0))"
    )

    assert result.exit_code != 0
    assert "PermissionError" in result.stderr
    assert "open" in result.stderr


@pytest.mark.parametrize(
    "module", ["os", "subprocess", "socket", "ctypes", "importlib", "shutil", "pickle"]
)
def test_a_denied_import_is_refused(module: str) -> None:
    result = codemode.run(f"import {module}")

    assert result.exit_code != 0
    assert f"import of {module}" in result.stderr


def test_no_socket_module_is_loaded_to_reach_around_the_import_list() -> None:
    """No egress is the import and the preload set, not the proxy variable."""
    result = codemode.run("import fractions\nprint(fractions.sys.modules.get('_socket'))")

    assert result.exit_code == 0
    assert result.stdout == "None\n", "socket and _socket must not be preloaded"


def test_ambient_secrets_do_not_reach_the_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CITADEL_CODE_TEST_SECRET", SECRET)

    result = codemode.run("import fractions\nprint(fractions.sys.modules['posix'].environ)")

    assert SECRET not in result.stdout
    assert "CITADEL_CODE_TEST_SECRET" not in result.stdout


def test_the_wall_clock_bound_returns_no_partial_unsanitised_output() -> None:
    started = time.monotonic()
    result = codemode.run(f"print('{SECRET}')\nwhile True:\n    pass", timeout=0.3)

    assert time.monotonic() - started < 5
    assert result.timed_out is True
    assert result.exit_code == 124
    assert result.stdout == "", "the child's buffered output must not leak on a kill"
    assert SECRET not in result.stdout + result.stderr


def test_the_output_bound_truncates_rather_than_grows() -> None:
    result = codemode.run("print('x' * 200_000)")

    assert result.truncated is True
    assert len(result.stdout.encode()) <= codemode.CODE_MAX_STREAM_BYTES


def test_the_catalog_keeps_the_tier_owner_and_transport() -> None:
    spec = load_catalog()["run_code"]

    assert (spec.tier, spec.agent, spec.transport) == ("T0", "docker", "code")
    with pytest.raises(CommandDenied, match="no allowlisted command"):
        build_argv("run_code", {"code": "print(1)"})


def _imports_codemode(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(
            alias.name == "citadel.tools.codemode" for alias in node.names
        ):
            return True
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module in {"citadel.tools.codemode", "citadel.tools"} and any(
                alias.name == "codemode" for alias in node.names
            ):
                return True
            if module == "citadel.tools.codemode":
                return True
    return False


def test_only_the_sandbox_runner_imports_code_mode() -> None:
    """The API and the workers have no interpreter path; the runner is the one."""
    importers = {
        str(path.relative_to(SRC)) for path in SRC.rglob("*.py") if _imports_codemode(path)
    }

    assert importers == {"citadel/tools/runner.py"}, importers
    assert os.path.basename(importers.pop()) == "runner.py"
