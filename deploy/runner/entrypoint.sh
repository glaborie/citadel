#!/bin/sh
# Register this container as a single-job (ephemeral) runner, then serve it.
# All inputs come from the environment; no token is written to a file.
set -eu

: "${RUNNER_REPO_URL:?RUNNER_REPO_URL must be set}"
: "${RUNNER_TOKEN:?RUNNER_TOKEN must be set}"

RUNNER_NAME="${RUNNER_NAME:-citadel-wsl-1}"
RUNNER_LABELS="${RUNNER_LABELS:-citadel-ci}"
RUNNER_WORKDIR="${RUNNER_WORKDIR:-/_work}"

cd /home/runner

# --replace avoids stale registrations when the same name is reused locally.
# --ephemeral: GitHub deregisters after one job. --disableupdate: no in-place
# self-update; the base-image digest is the only version control.
# No `set -x`: the token must never reach the job log.
./config.sh \
  --unattended \
  --url "$RUNNER_REPO_URL" \
  --token "$RUNNER_TOKEN" \
  --name "$RUNNER_NAME" \
  --labels "$RUNNER_LABELS" \
  --work "$RUNNER_WORKDIR" \
  --ephemeral \
  --disableupdate \
  --replace

exec ./run.sh
