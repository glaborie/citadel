#!/usr/bin/env bash
# Start one ephemeral, non-root self-hosted runner for glaborie/citadel.
# Requires `gh` authenticated with admin rights on the repository: this script
# mints a fresh registration token and never writes it to disk.
set -euo pipefail

cd "$(dirname "$0")"

REPO="${RUNNER_REPO:-glaborie/citadel}"

if ! command -v gh >/dev/null 2>&1; then
  echo "gh CLI is required (https://cli.github.com)" >&2
  exit 2
fi
if ! gh auth status >/dev/null 2>&1; then
  echo "run 'gh auth login' first (needs admin on $REPO)" >&2
  exit 2
fi

# The token is single-use, valid for one hour, and consumed by config.sh.
# Never echo it and never put it in a file. It does appear in this container's
# environment (docker inspect), which is an accepted local trade-off: anyone
# able to read that already has Docker access on this host.
TOKEN="$(gh api -X POST -q .token "repos/$REPO/actions/runners/registration-token")"
if [ -z "$TOKEN" ]; then
  echo "GitHub did not return a registration token" >&2
  exit 1
fi

RUNNER_TOKEN="$TOKEN" exec docker compose run --rm --build runner
