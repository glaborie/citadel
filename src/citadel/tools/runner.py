"""Sandbox executor: runs allowlisted CLI commands, never a shell.

This is the last line of defence. The worker already validated policy, the
catalog and the allowlist; this service re-validates and refuses anything that
could disclose secrets before DLP exists, because a caller it cannot trust is
still a caller.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import urllib.error
import urllib.parse
from functools import partial
from typing import Annotated, Any
from urllib.request import Request

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from citadel import __version__
from citadel.env import schema_endpoints, secret
from citadel.identity import IdentityError
from citadel.identity.bearer import require_run_token
from citadel.identity.run_token import RUNNER_AUDIENCE, RunContext, bind_identity
from citadel.limits import BoundedArguments
from citadel.net import open_url
from citadel.policy.catalog import load_catalog
from citadel.tools import CommandDenied, build_argv, codemode
from citadel.tools.bounds import DEFAULT_OUTPUT_LIMIT, Bounded, bound
from citadel.tools.guard import guard as _guard

COMMAND_TIMEOUT_SECONDS = 30
MAX_OUTPUT_BYTES = int(os.environ.get("CITADEL_TOOL_OUTPUT_MAX_BYTES", DEFAULT_OUTPUT_LIMIT))

# Nothing from the ambient environment reaches the child process. The GitHub
# token is only exposed to `gh`, so `docker ps` cannot read it.
SAFE_ENV_KEYS = ("PATH", "DOCKER_HOST", "HOME", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")
BINARY_ENV_KEYS = {"gh": ("GH_TOKEN",)}

# No opt-in: the sidecar is reachable from `tools` and `sandbox`, so a reader
# of its schema is a workload, not a developer (#233).
app = FastAPI(title="Citadel Tool Runner", version=__version__, **schema_endpoints(opt_in=False))


class ExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent: str
    # The tenant and run the caller claims to act for; both must equal the
    # token's claims, so a leaked token for one run cannot be spent on another.
    tenant_id: str
    run_id: str
    tool: str
    # Refused at parse time, before the detector or the argv builder sees it.
    arguments: BoundedArguments = {}


class ExecuteResponse(BaseModel):
    allowlist_id: str
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool
    # Code mode only: the interpreter was killed at the wall clock or CPU bound.
    timed_out: bool = False
    # The digest of the stream before it was bounded, so a caller can prove what
    # it did not receive instead of trusting the flag.
    output_sha256: str = ""
    original_bytes: int = 0
    omitted_bytes: int = 0
    # One report per DLP surface, including passes: the audit ledger has to show
    # that the control ran, not only that it found something.
    dlp: list[dict[str, Any]]


def _child_env(binary: str = "") -> dict[str, str]:
    env = {key: os.environ[key] for key in SAFE_ENV_KEYS if key in os.environ}
    if binary in BINARY_ENV_KEYS:
        # The token reaches only the child that needs it, and comes from a
        # mounted file so the container environment never carries it.
        try:
            for name in BINARY_ENV_KEYS[binary]:
                env[name] = secret(name)
        except KeyError:
            # Unconfigured gh is a refusal from gh itself, never a silent pass.
            pass
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.setdefault("HOME", tempfile.gettempdir())
    return env


def run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """Executed as an argv list with shell=False. No pipes, no redirection."""
    # build_argv() and allowlist.match() already validated argv; taint stops there.
    # nosemgrep: python.django.security.injection.command.subprocess-injection.subprocess-injection
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT_SECONDS,
        # argv[0] is the allowlisted binary; only gh receives GH_TOKEN from the file.
        # nosemgrep: python.fastapi.os.tainted-os-command-stdlib-fastapi.tainted-os-command-stdlib-fastapi  # noqa: E501
        env=_child_env(argv[0] if argv else ""),
        shell=False,
        check=False,
    )


def _docker_base_url() -> str:
    parts = urllib.parse.urlsplit(os.environ.get("DOCKER_HOST", ""))
    if parts.scheme != "tcp" or not parts.hostname:
        raise RuntimeError("DOCKER_HOST must be a tcp URL for direct container reads")
    port = parts.port or 2375
    return f"http://{parts.hostname}:{port}"


def _docker_get(path: str) -> bytes:
    request = Request(_docker_base_url() + path, method="GET")
    with open_url(request, timeout=COMMAND_TIMEOUT_SECONDS) as response:
        data: bytes = response.read()
    return data


def _demux_logs(body: bytes) -> tuple[str, str]:
    """Decode Docker's non-TTY multiplexed log stream into stdout and stderr."""
    out: list[str] = []
    err: list[str] = []
    offset = 0
    while offset + 8 <= len(body):
        stream = body[offset]
        size = int.from_bytes(body[offset + 4 : offset + 8], "big")
        end = offset + 8 + size
        if stream not in (1, 2) or end > len(body) or body[offset + 1 : offset + 4] != b"\0\0\0":
            # Not a multiplexed frame: fall back to raw text rather than lose it.
            return body.decode("utf-8", errors="replace"), ""
        target = out if stream == 1 else err
        target.append(body[offset + 8 : end].decode("utf-8", errors="replace"))
        offset = end
    if offset != len(body):
        out.append(body[offset:].decode("utf-8", errors="replace"))
    return "".join(out), "".join(err)


def _logs_query(options: list[str]) -> dict[str, str]:
    query: dict[str, str] = {"stdout": "1", "stderr": "1"}
    flags = {"--details": "details", "--timestamps": "timestamps", "-t": "timestamps"}
    values = {"--tail": "tail", "--since": "since", "--until": "until"}
    index = 0
    while index < len(options):
        token = options[index]
        if token in flags:
            query[flags[token]] = "1"
        elif token in values and index + 1 < len(options):
            query[values[token]] = options[index + 1]
            index += 1
        index += 1
    return query


def _docker_logs(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """Read logs by container name instead of letting the CLI resolve it to an id.

    The CLI inspects the name and then calls `/containers/<id>/logs`; the socket
    proxy deliberately allows only Citadel's name paths, so the CLI's second hop
    is refused. The same name-scoped endpoint is allowed directly (#479).
    """
    name = argv[2]
    encoded = urllib.parse.quote(name, safe="")
    query = _logs_query(argv[3:])
    try:
        meta = json.loads(_docker_get(f"/containers/{encoded}/json"))
        body = _docker_get(f"/containers/{encoded}/logs?{urllib.parse.urlencode(query)}")
    except urllib.error.HTTPError as exc:
        detail = "No such container" if exc.code == 404 else f"docker API error {exc.code}"
        return subprocess.CompletedProcess(argv, 1, "", f"{detail}: {name}\n")
    except (OSError, RuntimeError, ValueError) as exc:
        return subprocess.CompletedProcess(argv, 1, "", f"docker logs failed: {exc}\n")
    if meta.get("Config", {}).get("Tty"):
        return subprocess.CompletedProcess(argv, 0, body.decode("utf-8", errors="replace"), "")
    stdout, stderr = _demux_logs(body)
    return subprocess.CompletedProcess(argv, 0, stdout, stderr)


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


def _refuse_write(tool: str) -> None:
    """A T1 command is refused before its arguments are examined.

    The sandbox never builds the argv of a command the operator owns, so an
    argument that would be refused for its own reasons must not mask the tier
    refusal - and the difference between the two messages must not become a way to
    probe which commands exist.
    """
    spec = load_catalog().get(tool)
    if spec is not None and spec.tier != "T0":
        command = spec.command or tool
        raise HTTPException(
            status_code=403, detail=f"{command} is {spec.tier}; use the operator service"
        )


def _output_limit(command: Any) -> int:  # noqa: ANN401 - an allowlist entry
    """The command's own transport cap, or the runner default.

    A diff of a large branch is the output the caller asked for; a log is a stream
    to grep. The override lives on the allowlist entry, so raising it is a catalog
    change with a review attached rather than an environment variable nobody sees.
    """
    return int(command.output_limit or MAX_OUTPUT_BYTES)


def _code_source(request: ExecuteRequest) -> str:
    code = request.arguments.get("code")
    if set(request.arguments) != {"code"} or not isinstance(code, str):
        raise HTTPException(status_code=403, detail="run_code takes one string argument, code")
    if len(code) > codemode.CODE_MAX_SOURCE_CHARS:
        raise HTTPException(
            status_code=403,
            detail=f"code exceeds {codemode.CODE_MAX_SOURCE_CHARS} characters",
        )
    return code


def _gate_code_streams(
    outcome: codemode.CodeResult, reports: list[dict[str, Any]]
) -> tuple[Bounded, Bounded]:
    """Gate both streams before either is bounded, then bound them."""
    stdout_checked, report = _guard(outcome.stdout, surface="output")
    reports.append(report)
    stderr_checked, report = _guard(outcome.stderr, surface="output")
    reports.append(report)
    return (
        bound(stdout_checked, limit=MAX_OUTPUT_BYTES),
        bound(stderr_checked, limit=MAX_OUTPUT_BYTES),
    )


def _run_code(code: str) -> codemode.CodeResult:
    try:
        return codemode.run(code)
    except codemode.CodeModeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


def _execute_code(request: ExecuteRequest, reports: list[dict[str, Any]]) -> ExecuteResponse:
    """Code mode: the same identity, DLP and bound as a CLI call, no argv.

    The arguments were already gated as an input surface before this point. The
    interpreter's two streams are gated as output surfaces and bounded after the
    full text was scanned, exactly like command output.
    """
    outcome = _run_code(_code_source(request))
    bounded_stdout, bounded_stderr = _gate_code_streams(outcome, reports)
    return ExecuteResponse(
        allowlist_id="code.python",
        exit_code=outcome.exit_code,
        stdout=bounded_stdout.text,
        stderr=bounded_stderr.text,
        truncated=outcome.truncated or bounded_stdout.truncated or bounded_stderr.truncated,
        timed_out=outcome.timed_out,
        output_sha256=bounded_stdout.sha256,
        original_bytes=bounded_stdout.original_bytes,
        omitted_bytes=bounded_stdout.omitted_bytes,
        dlp=reports,
    )


def _code_response(
    request: ExecuteRequest, ctx: RunContext, reports: list[dict[str, Any]]
) -> ExecuteResponse | None:
    spec = load_catalog().get(request.tool)
    if spec is None or spec.transport != "code":
        return None
    if spec.agent != ctx.agent_id:
        raise HTTPException(status_code=403, detail="agent may not run this command")
    return _execute_code(request, reports)


@app.post("/execute")
def execute(  # noqa: SC210 - one dispatch branch; the handlers own the complexity
    request: ExecuteRequest,
    ctx: Annotated[RunContext, Depends(partial(require_run_token, audience=RUNNER_AUDIENCE))],
) -> ExecuteResponse:
    # Identity comes from the verified token; the body only has to agree with it.
    try:
        bind_identity(
            ctx, tenant_id=request.tenant_id, run_id=request.run_id, agent_id=request.agent
        )
    except IdentityError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    # The raw arguments are inspected before they are parsed. Validation rejects a
    # malformed argument with a 403, and a gate that only ran after validation would
    # leave that path - the one an agent hits by accident - as the only route into a
    # response body that never consulted the detector.
    reports: list[dict[str, Any]] = []
    arguments = json.dumps(request.arguments, ensure_ascii=False)
    _, report = _guard(arguments, surface="input")
    reports.append(report)

    _refuse_write(request.tool)

    code_response = _code_response(request, ctx, reports)
    if code_response is not None:
        return code_response

    try:
        argv, command = build_argv(request.tool, request.arguments)
    except CommandDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    if command.agent != ctx.agent_id:
        raise HTTPException(status_code=403, detail="agent may not run this command")
    # The tier was refused above, before any argument was examined; this asserts
    # the built command agrees with the catalog rather than relying on the order.
    if command.tier != "T0":  # pragma: no cover - _refuse_write raises first
        raise HTTPException(
            status_code=403, detail=f"{command.id} is {command.tier}; use the operator service"
        )

    try:
        completed = _docker_logs(argv) if command.id == "docker.logs" else run(argv)
    except FileNotFoundError as exc:
        # e.g. gh is not installed in the sandbox yet; say so plainly.
        raise HTTPException(
            status_code=503, detail=f"{argv[0]} is not available in the sandbox"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="command timed out") from exc

    # Scan the whole stream, then bound it. Clipping first would hand the
    # detector a shorter, cleaner string and call that a pass, which is exactly
    # how an output control becomes decorative: the secret past the cap is never
    # examined, and the caller is told the output was checked.
    # gate() returns the text it is safe to serve: findings are redacted in
    # place, so the value it hands back is the product, not a formality.
    stdout_checked, report = _guard(completed.stdout or "", surface="output")
    reports.append(report)
    stderr_checked, report = _guard(completed.stderr or "", surface="output")
    reports.append(report)

    limit = _output_limit(command)
    out = bound(stdout_checked, limit=limit)
    err = bound(stderr_checked, limit=limit)
    return ExecuteResponse(
        allowlist_id=command.id,
        exit_code=completed.returncode,
        stdout=out.text,
        stderr=err.text,
        truncated=out.truncated or err.truncated,
        output_sha256=out.sha256,
        original_bytes=out.original_bytes,
        omitted_bytes=out.omitted_bytes,
        dlp=reports,
    )
