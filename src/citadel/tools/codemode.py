"""Code mode: arbitrary Python inside the sandbox, never a shell.

The worker's argv builder never sees this path. A call names the catalog's
`run_code` tool and hands the source to this module, which starts a fresh
interpreter with no inherited environment, an empty working directory, rlimits
and a deny-by-default audit hook. The hook is the boundary that survives the
object graph: `__subclasses__()` can still reach `FileIO`, but the `open` event
it raises is refused, and a socket, a subprocess or an import has the same fate.
Module imports are allowed only for a preloaded stdlib subset whose files are
already in memory, so the import machinery never opens a path on demand.

This is defence in depth, not the whole boundary: the container still has no
Docker socket, no host mount and only the read door to the DLP detector. gVisor
remains the upgrade in ADR-012.
"""

from __future__ import annotations

import contextlib
import json
import os
import resource
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import BinaryIO, Final

from citadel.tools.bounds import DEFAULT_OUTPUT_LIMIT

CODE_TIMEOUT_SECONDS: Final = 5.0
CODE_CPU_SECONDS: Final = 5
CODE_MEMORY_BYTES: Final = 256 * 1024 * 1024
CODE_MAX_SOURCE_CHARS: Final = 20_000
# One stream may be this large inside the child; the whole JSON result (both
# streams plus overhead) must still fit the parent's read and the rlimit.
CODE_MAX_STREAM_BYTES: Final = DEFAULT_OUTPUT_LIMIT
TIMEOUT_EXIT_CODE: Final = 124
_CODE_MAX_RESULT_BYTES: Final = 4 * CODE_MAX_STREAM_BYTES

# Files in the image are read-only and the child gets no environment, but the
# limits still matter: an infinite loop or a 1 GB print must end at the bound,
# not at the container's memory limit.
_RLIMIT_FSIZE_BYTES: Final = 1024 * 1024
_RLIMIT_NOFILE: Final = 16
_RLIMIT_NPROC: Final = 16
_LIMITS: Final = (
    (resource.RLIMIT_CPU, CODE_CPU_SECONDS),
    (resource.RLIMIT_AS, CODE_MEMORY_BYTES),
    (resource.RLIMIT_FSIZE, _RLIMIT_FSIZE_BYTES),
    (resource.RLIMIT_CORE, 0),
    (resource.RLIMIT_NOFILE, _RLIMIT_NOFILE),
    (resource.RLIMIT_NPROC, _RLIMIT_NPROC),
)


class CodeModeError(Exception):
    """The interpreter could not be run; never downgraded to an allow."""


@dataclass(frozen=True)
class CodeResult:
    stdout: str
    stderr: str
    exit_code: int
    truncated: bool
    timed_out: bool


# Preloaded before the hook is installed. Each of these was checked to import
# without reaching os, socket, subprocess or ctypes; modules that do (statistics
# reaches os through random, dataclasses through inspect) are deliberately absent
# and their import is refused with the rest.
_SAFE_ROOTS = (
    "collections",
    "datetime",
    "decimal",
    "fractions",
    "functools",
    "itertools",
    "json",
    "math",
    "re",
    "string",
    "textwrap",
)

_BOOTSTRAP = r"""
import io
import json as _json
import resource as _resource
import sys

for _name, _value in __LIMITS__:
    _resource.setrlimit(_name, (_value, _value))

for _name in __ROOTS__:
    __import__(_name)

_loaded = frozenset(sys.modules)
_roots = frozenset(__ROOTS__)
_denied_prefixes = (
    "open", "os.", "socket.", "subprocess.", "ctypes.", "importlib.", "shutil.",
    "tempfile.", "urllib.", "http.", "fcntl.", "pty.", "resource.", "mmap.",
    "multiprocessing.", "asyncio.", "sys.addaudithook", "sys.settrace",
    "sys.setprofile",
)

def _audit(event, args):
    if event == "import":
        name = str(args[0])
        root = name.partition(".")[0]
        if root in _roots and name in _loaded:
            return
        raise PermissionError("import of %s is not allowed" % name)
    if event == "open" or event.startswith(_denied_prefixes):
        raise PermissionError("%s is not allowed" % event)

_number = int
_real_import = __import__

def _import(name, globals=None, locals=None, fromlist=(), level=0):
    root = str(name).partition(".")[0]
    if level or root not in _roots:
        raise PermissionError("import of %s is not allowed" % name)
    return _real_import(name, globals, locals, fromlist, level)

builtins = __builtins__
if isinstance(builtins, dict):
    _builtins = dict(builtins)
    _builtins["__import__"] = _import
    for _name in ("open", "input", "breakpoint", "exit", "quit", "help"):
        _builtins.pop(_name, None)
else:
    _builtins = {k: v for k, v in vars(builtins).items() if k not in {
        "open", "input", "breakpoint", "exit", "quit", "help"
    }}
    _builtins["__import__"] = _import

class _Capped(io.StringIO):
    def __init__(self, limit):
        super().__init__()
        self.limit = limit
        self.truncated = False

    def write(self, text):
        if not isinstance(text, str):
            text = str(text)
        remaining = self.limit - self.tell()
        if remaining <= 0:
            self.truncated = True
            return 0
        if len(text) > remaining:
            text = text[:remaining]
            self.truncated = True
        return super().write(text)

payload = _json.loads(sys.stdin.read())
sys.stdin = io.StringIO("")
_limit = _number(payload.get("limit", 65536))
out = _Capped(_limit)
err = _Capped(_limit)
real_stdout = sys.stdout
sys.stdout = out
sys.stderr = err
sys.addaudithook(_audit)
exit_code = 0
try:
    exec(compile(payload["source"], "<code>", "exec"), {"__builtins__": _builtins})
except BaseException as exc:
    exit_code = 1
    err.write("%s: %s\n" % (type(exc).__name__, exc))
finally:
    sys.stdout = real_stdout
    sys.stderr = sys.__stderr__
result = _json.dumps({
    "stdout": out.getvalue(),
    "stderr": err.getvalue(),
    "exit_code": exit_code,
    "truncated": out.truncated or err.truncated,
})
sys.stdout.write("\x1eCITADEL-CODE-RESULT " + result + "\n")
sys.stdout.flush()
""".replace("__ROOTS__", repr(_SAFE_ROOTS)).replace("__LIMITS__", repr(_LIMITS))


def _parse(raw: bytes) -> CodeResult | None:
    marker = b"\x1eCITADEL-CODE-RESULT "
    index = raw.rfind(marker)
    if index < 0:
        return None
    try:
        payload = json.loads(raw[index + len(marker) :].decode("utf-8", errors="replace"))
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    try:
        exit_code = int(payload.get("exit_code", 1))
    except (TypeError, ValueError):
        # The marker text is writable by the child; a malformed one is no result.
        return None
    return CodeResult(
        stdout=str(payload.get("stdout", "")),
        stderr=str(payload.get("stderr", "")),
        exit_code=exit_code,
        truncated=bool(payload.get("truncated", False)),
        timed_out=False,
    )


def _spawn(sink: BinaryIO, workdir: str) -> subprocess.Popen[bytes]:
    try:
        return subprocess.Popen(  # noqa: S603 - fixed interpreter and bootstrap
            [sys.executable, "-I", "-S", "-B", "-c", _BOOTSTRAP],
            stdin=subprocess.PIPE,
            stdout=sink,
            stderr=subprocess.DEVNULL,
            cwd=workdir,
            env={},
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:  # pragma: no cover - the image always has python
        raise CodeModeError(f"the code-mode interpreter did not start: {exc}") from exc


def _communicate(process: subprocess.Popen[bytes], payload: bytes, timeout: float) -> bool:
    """Wait, or kill the whole group at the wall clock. Returns whether it timed out."""
    try:
        process.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        # start_new_session put the child in its own process group; killing the
        # group also ends anything it managed to start.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, 9)
        process.communicate()
        return True
    return False


def _collect(payload: bytes, timeout: float) -> tuple[bytes, bool, int]:
    """Run the child to completion, the wall clock or its CPU limit."""
    with tempfile.TemporaryDirectory() as workdir, tempfile.TemporaryFile() as sink:
        process = _spawn(sink, workdir)
        timed_out = _communicate(process, payload, timeout)
        sink.seek(0)
        return sink.read(_CODE_MAX_RESULT_BYTES + 1), timed_out, process.returncode


def _missing_result(timed_out: bool, returncode: int) -> CodeResult:
    """A CPU-limit kill leaves no result line: a timeout by another name."""
    killed = timed_out or returncode in (-signal.SIGKILL, -signal.SIGXCPU)
    return CodeResult(
        stdout="",
        stderr="code mode timed out" if killed else "code mode ended without a result",
        exit_code=TIMEOUT_EXIT_CODE if killed else 1,
        truncated=False,
        timed_out=killed,
    )


def _payload(source: str, output_limit: int) -> bytes:
    if len(source) > CODE_MAX_SOURCE_CHARS:
        raise CodeModeError(
            f"code is {len(source)} characters; the limit is {CODE_MAX_SOURCE_CHARS}"
        )
    return json.dumps({"source": source, "limit": output_limit}).encode()


def run(
    source: str,
    *,
    timeout: float = CODE_TIMEOUT_SECONDS,
    output_limit: int = CODE_MAX_STREAM_BYTES,
) -> CodeResult:
    """Run source in a fresh interpreter and return its bounded answer.

    Every failure is a result with no output, never an exception carrying the
    child's text: the caller cannot tell a refused escape from a crash, which is
    the point.
    """
    raw, timed_out, returncode = _collect(_payload(source, output_limit), timeout)
    outcome = _parse(raw)
    if outcome is None:
        return _missing_result(timed_out, returncode)
    if timed_out:
        return CodeResult(
            stdout=outcome.stdout,
            stderr=outcome.stderr,
            exit_code=TIMEOUT_EXIT_CODE,
            truncated=outcome.truncated,
            timed_out=True,
        )
    return outcome
