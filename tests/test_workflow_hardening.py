"""Workflow hardening: the token floor and the hashed install CodeQL flagged (#40, #41)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
REQUIREMENTS = ROOT / ".github" / "requirements-smellcheck.txt"
COMMIT_SHA = re.compile(r"@[0-9a-f]{40}$")
HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})")


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_every_workflow_declares_a_read_only_floor() -> None:
    """#40: a workflow with no top-level permissions inherits the repository default."""
    missing = [
        path.name for path in WORKFLOWS if not re.search(r"^permissions:", _text(path), re.M)
    ]
    assert not missing, f"no top-level permissions block: {missing}"


def test_every_action_is_pinned_to_a_commit() -> None:
    """A mutable tag is a supply-chain dependency on whatever the tag points at today."""
    unpinned: list[str] = []
    for path in WORKFLOWS:
        for line in _text(path).splitlines():
            if "uses:" not in line or line.lstrip().startswith("#"):
                continue
            reference = line.split("uses:", 1)[1].strip().split()[0]
            if reference.startswith("./"):  # a local action is this repository
                continue
            if not COMMIT_SHA.search(reference):
                unpinned.append(f"{path.name}: {reference}")
    assert not unpinned, f"actions not pinned to a 40-character SHA: {unpinned}"


def test_the_smell_job_cannot_write_anything() -> None:
    """The job reads source and fails on findings; nothing in it writes to GitHub."""
    text = _text(ROOT / ".github" / "workflows" / "smellcheck.yml")

    assert text.count("permissions:") == 1, "a job-level block could widen the floor"
    block = text.split("permissions:", 1)[1].split("\njobs:", 1)[0]
    assert "contents: read" in block
    assert ": write" not in block


def test_the_opencode_job_cannot_mint_an_oidc_token() -> None:
    """#348: the comment body is the prompt, and any commenter can write one.

    The job holds the repository's model key, so the trigger admits only a
    trusted association, and the run is handed this job's own least-privilege
    token rather than one exchanged from an OIDC token for an OpenCode App
    installation token. The residual risk - a compromised account in one of those
    roles still passes the check - is recorded in the file itself.
    """
    text = _text(ROOT / ".github" / "workflows" / "opencode.yml")

    for association in ("OWNER", "MEMBER", "COLLABORATOR"):
        assert f"github.event.comment.author_association == '{association}'" in text, (
            f"the job runs for a {association} comment and nothing wider"
        )

    granted = re.search(r"^\s+permissions:\n((?:\s{6}[a-z-]+: \w+\n)+)", text, re.MULTILINE)
    assert granted is not None, "the job declares no permissions block"
    assert {line.strip() for line in granted.group(1).splitlines()} == {
        "contents: read",
        "pull-requests: write",
    }, "the job holds more than the checkout and the reply"

    # Without this input the action exchanges an OIDC token and the run fails,
    # so it is what keeps the missing permission from being a silent break.
    assert re.search(r"^\s+use-github-token:\s*'true'$", text, re.MULTILINE), (
        "the action would exchange an OIDC token the job cannot mint"
    )
    assert "Residual risk" in text, "the risk the association check cannot remove is unrecorded"


def _jobs(path: Path) -> dict[str, str]:
    """Each job block of a workflow, keyed by its id."""
    text = _text(path)
    assert "\njobs:\n" in text, f"{path.name} declares no jobs"
    blocks = re.split(r"(?m)^  ([a-z0-9_-]+):\s*$", text.split("\njobs:\n", 1)[1])
    return {blocks[i]: blocks[i + 1] for i in range(1, len(blocks) - 1, 2)}


def test_only_the_coverage_job_can_mint_a_token() -> None:
    """#460: `id-token: write` sat in the job that runs the pull request's code.

    A token a job can mint is a token the code in that job can read, so the
    permission belongs to a job that executes nothing from the pull request.
    `coverage` qualifies only while its steps are a checkout, a download and
    `uses:` entries: a `run:` added there hands the token to the pull request.
    """
    jobs = _jobs(ROOT / ".github" / "workflows" / "ci.yml")

    minting = {
        name
        for name, body in jobs.items()
        if re.search(r"^\s+id-token: write", body, re.MULTILINE)
    }
    assert minting == {"coverage"}, f"jobs that can mint a token: {sorted(minting)}"

    executed = [
        line
        for line in jobs["coverage"].splitlines()
        if not line.lstrip().startswith("#") and re.match(r"^\s+(-\s+)?run:", line)
    ]
    assert not executed, f"the job that mints a token runs repository code: {executed}"


def test_the_coverage_upload_waits_for_a_green_suite() -> None:
    """An upload needs the report, and a failed upload still has to fail the gate."""
    jobs = _jobs(ROOT / ".github" / "workflows" / "ci.yml")

    assert "needs.test.result == 'success'" in jobs["coverage"], (
        "the upload runs when the suite produced no report"
    )
    for job in ("test", "coverage"):
        assert "coverage-xml" in jobs[job], f"{job}: the artifact is not wired"

    needs = jobs["check"].split("needs:", 1)[1].splitlines()[0]
    assert "coverage" in needs, "a failed upload no longer fails the gate"


def test_sarif_uploads_are_skipped_for_fork_pulls() -> None:
    """#460: a fork's pull request holds a read-only token, so every upload failed.

    `security-events: write` is not granted to a fork's pull request run, so
    `upload-sarif` failed there and took Security · Gate with it - a gate no
    change from the fork could ever pass. The upload is skipped instead; the
    scan still runs and still reports.
    """
    text = _text(ROOT / ".github" / "workflows" / "security.yml")
    guard = "github.event.pull_request.head.repo.full_name == github.repository"

    uploads = [
        step for step in re.split(r"(?m)^      - ", text) if "upload-sarif@" in step
    ]
    assert len(uploads) == 9, (
        "an upload was added or removed: guard it like the others, then bump this"
    )
    for step in uploads:
        assert guard in step, f"unguarded upload: {step.splitlines()[0]!r}"


def test_every_security_job_reaches_the_gate() -> None:
    """#517: a scanner the gate does not wait on reports to the UI and blocks nothing."""
    jobs = _jobs(ROOT / ".github" / "workflows" / "security.yml")

    needs = re.search(r"^    needs: \[([^\]]+)\]", jobs["security-check"], re.MULTILINE)
    assert needs is not None, "the gate no longer declares a needs list"
    gated = {name.strip() for name in needs.group(1).split(",")}
    missing = set(jobs) - gated - {"security-check"}
    assert not missing, f"jobs the gate does not wait on: {sorted(missing)}"


def _logical_requirements(text: str) -> list[str]:
    """One entry per requirement: backslash continuations joined, comments dropped.

    Hash-pinned requirements are written across lines - the pin on the first, the
    digests indented under it - so a line-by-line parser sees a requirement with no
    hash and calls it a failure.
    """
    return [
        line.strip()
        for line in text.replace("\\\n", " ").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def test_the_smell_gate_installs_from_hashes() -> None:
    """#41: `pip install smellcheck` ran whatever PyPI served next, by name."""
    text = _text(ROOT / ".github" / "workflows" / "smellcheck.yml")

    installs = [line for line in text.splitlines() if re.search(r"\bpip[0-9]* install\b", line)]
    assert installs, "the workflow no longer installs anything; this test is asleep"
    for line in installs:
        assert "--require-hashes" in line, f"unhashed install: {line.strip()}"
        assert "requirements-smellcheck.txt" in line

    pins = _logical_requirements(_text(REQUIREMENTS))
    assert pins, "the requirements file pins nothing"
    for line in pins:
        assert "==" in line, f"not pinned to a version: {line}"
        assert HASH.search(line), f"no sha256 hash: {line}"


HADOLINT_IMAGE = re.compile(r"hadolint/hadolint:v[0-9.]+@sha256:[0-9a-f]{64}")


def test_the_dockerfile_lint_is_pinned_and_shared_with_ci() -> None:
    """#229: hadolint has no PyPI release, so the pin is the image digest.

    The requirements-file pattern above does not apply here. What keeps a local
    green and CI honest is that the workflow runs the target `make check` runs,
    against a digest rather than a tag.
    """
    assert HADOLINT_IMAGE.search(_text(ROOT / "Makefile")), "the linter image is not digest-pinned"

    printed = subprocess.run(
        ["make", "-n", "check"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    assert any("dockerfile-lint" in line for line in printed.splitlines()), (
        "make check no longer lints the Dockerfiles"
    )

    ci = _text(ROOT / ".github" / "workflows" / "ci.yml")
    assert "make dockerfile-lint" in ci, "CI does not run the target make check runs"


def _compose_builds() -> tuple[set[str], set[str]]:
    """Every `citadel-<name>` image and Dockerfile a Compose build declares.

    The four Dockerfile targets are declared once in the `x-...` anchors and
    inherited with `<<: *name`; the reranker's is inline in its service block.
    Both are read, so a new anchor or a new service counts the same.
    """
    text = _text(ROOT / "compose.yaml")
    blocks = re.findall(r"^x-[a-z0-9_-]+:.*\n((?:  [^\n]*\n|\n)*)", text, re.MULTILINE)
    blocks += [
        body
        for _, body in re.findall(
            r"^  ([a-z0-9_-]+):\s*\n((?:    [^\n]*\n|\n)*)", text, re.MULTILINE
        )
    ]

    images: set[str] = set()
    dockerfiles: set[str] = set()
    for body in blocks:
        if not re.search(r"^\s+build:", body, re.MULTILINE):
            continue
        image = re.search(r"^\s+image:\s*citadel-([a-z0-9-]+):", body, re.MULTILINE)
        if image:
            images.add(image.group(1))
        dockerfile = re.search(r"^\s+dockerfile:\s*(\S+)$", body, re.MULTILINE)
        if dockerfile:
            dockerfiles.add(dockerfile.group(1))
    return images, dockerfiles


def test_every_image_compose_builds_is_trivy_scanned() -> None:
    """#388: the image scan covered `app` only, so four images went unexamined.

    Trivy on the pinned reranker base found 70 fixable HIGH/CRITICAL OS
    vulnerabilities that no other scan could see. A new image in compose.yaml
    is the way this regresses quietly, so the set is read from Compose rather
    than listed here.
    """
    images, dockerfiles = _compose_builds()
    assert {"app", "operator", "sandbox", "fetcher", "reranker"} <= images, images

    security = _text(ROOT / ".github" / "workflows" / "security.yml")
    for name in sorted(images):
        assert f"-t citadel-{name}:ci" in security, f"{name} is never built"
        assert f"image-ref: citadel-{name}:ci" in security, f"{name} is never scanned"
        assert f"category: trivy-image-{name}" in security, f"{name} SARIF is never uploaded"
    for dockerfile in sorted(dockerfiles):
        assert f"-f {dockerfile}" in security, f"{dockerfile} is never built"


def test_the_local_gate_runs_the_pinned_version() -> None:
    """`make check` judging with a newer release than CI is a green that means less.

    `make -n` evaluates the `$(shell ...)` that reads the requirements file without
    running anything, so a broken extraction fails here rather than at the install step.
    """
    pinned = re.search(r"^smellcheck==([0-9][0-9.]*)", _text(REQUIREMENTS), re.MULTILINE)
    assert pinned is not None, "requirements-smellcheck.txt pins no version"

    printed = subprocess.run(
        ["make", "-n", "check"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    smell_lines = [line for line in printed.splitlines() if "uvx smellcheck" in line]
    assert smell_lines, "make check no longer runs the smell gate"
    assert f"smellcheck=={pinned.group(1)} " in smell_lines[0], smell_lines[0]
