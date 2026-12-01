# syntax=docker/dockerfile:1
# Base images are pinned by digest; see docs/implementation-notes/v0.1-verification.md.
FROM ghcr.io/astral-sh/uv:0.13.5@sha256:32a7bb39b496babbd997b0a39a4d66c126bdaf5661b302bf6f06abda8deca6ff AS uv

# Docker CLI. Only the operator and the sandbox get it (ADR-023).
FROM docker:29-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d AS dockercli

# GitHub CLI, pinned by version and verified against the published checksum.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS ghcli
# The sha256sum pipe below must fail when the download fails: under /bin/sh the
# exit status is sha256sum's, so a truncated tarball would surface only as a
# checksum error. bash is present in every Debian base this file uses.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG GH_VERSION=2.105.0
ARG GH_SHA256=79e7ab5db738c48777b696e374f8b428f0647debfb424f44d2f426370407fe2f
# Deliberately unpinned (DL3008). The base image is digest-pinned and gh itself
# is pinned by version and checksum, so apt is only transport for the download:
# a `curl=7.*` pin is dropped from bookworm on the next Debian point release and
# breaks the weekly base-image rebuild without making the layer reproducible.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && curl -fsSL -o /tmp/gh.tgz \
      "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz" \
 && echo "${GH_SHA256}  /tmp/gh.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gh.tgz -C /tmp \
 && install -m 0755 "/tmp/gh_${GH_VERSION}_linux_amd64/bin/gh" /usr/local/bin/gh \
 && rm -rf /tmp/gh* /var/lib/apt/lists/*

FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# The fetcher is the only image that carries trafilatura. Keeping it out of the
# shared runtime keeps a scraper dependency off the API, workers and sandbox.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS build-fetcher
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --extra fetcher

# Shared runtime. Deliberately carries no CLI binaries.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS runtime
# The digest pins the OS, not its patch level: the Debian point releases that
# fix libzstd1 and zlib1g land between base-image rebuilds, and the Trivy gate
# in security.yml fails on them. Every shipped target is built from this stage,
# so the upgrade happens once. `--no-install-recommends` keeps it to upgrades.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 citadel
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY policy /app/policy
COPY skills /app/skills
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1
# Numeric (DL3066): 10001 is the `citadel` created above, so the id resolves on
# the host even when the name does not, and docker still reads HOME from the
# passwd entry.
USER 10001:10001

# API, approval console and workers: no docker, no gh.
FROM runtime AS app
EXPOSE 8000
CMD ["uvicorn", "citadel.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]

# The only T1 writer. Holds the docker and gh CLIs; the write token lives here.
FROM runtime AS operator
# Numeric per DL3066; 0:0 is root, the only user that may install packages.
USER 0:0
# gh shells out to git even when --repo/--base/--head are all explicit. It is
# only used for that lookup: no checkout exists and `git` is not allowlisted.
# Deliberately unpinned (DL3008): the base digest pins the OS release and git is
# used for one lookup with no configuration, so a point pin would break the next
# Debian rebuild without adding reproducibility.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=ghcli /usr/local/bin/gh /usr/local/bin/gh
USER 10001:10001
EXPOSE 8030
CMD ["uvicorn", "citadel.operator.app:app", "--host", "0.0.0.0", "--port", "8030"]

# The sandbox. Both CLIs, no socket, no egress except the proxy.
FROM runtime AS sandbox
USER 0:0
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=ghcli /usr/local/bin/gh /usr/local/bin/gh
USER 10001:10001
EXPOSE 8020
CMD ["uvicorn", "citadel.tools.runner:app", "--host", "0.0.0.0", "--port", "8020"]

# The bounded web fetcher. It has egress, so it is the one image that carries
# the scraper; it holds no secret, no model and no policy.
FROM runtime AS fetcher
COPY --from=build-fetcher /app/.venv /app/.venv
EXPOSE 8040
CMD ["uvicorn", "citadel.research.service:app", "--host", "0.0.0.0", "--port", "8040"]
