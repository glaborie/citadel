# Self-hosted GitHub Actions runner (register-only)

A single ephemeral, non-root runner container registered to
`glaborie/citadel`. This directory is deliberately separate from the root
`compose.yaml`: it does **not** change `docker compose up` or any workflow.

No `.github/workflows` job targets this runner yet. Registration and health are
the whole point of this change; migrating jobs is a separate decision.

## Files

| File | Role |
| --- | --- |
| `Dockerfile` | Digest-pinned `actions/runner` 2.338.2 image, forced to uid 1001 |
| `entrypoint.sh` | Registers with `--ephemeral --disableupdate`, then runs the agent |
| `compose.yaml` | One container: no published ports, no host mounts, no Docker socket |
| `start.sh` | Mints a fresh registration token with `gh` and starts the container |

## Prerequisites

- Docker on this host, and `gh` authenticated with **admin** rights on the repo
  (`gh api` needs that for the registration-token endpoint).
- Outbound HTTPS to `github.com` and `ghcr.io` from the container.

## Start and verify

```sh
bash deploy/runner/start.sh
```

While it is running, in another shell:

```sh
gh api repos/glaborie/citadel/actions/runners \
  --jq '.runners[] | {name, status, labels: [.labels[].name]}'
```

Expected: `citadel-wsl-1` is `online` with `self-hosted`, `Linux`, `X64` and
`citadel-ci`. Stop with Ctrl-C; `run --rm` deletes the container. An ephemeral
runner takes at most one job, then GitHub deregisters it — a new `start.sh`
call registers a fresh one.

Override the identity without editing files:

```sh
RUNNER_NAME=citadel-wsl-2 RUNNER_LABELS=citadel-ci,docker-host bash deploy/runner/start.sh
```

## Security notes

- **Public repository.** Anyone can fork it. The dedicated `citadel-ci` label
  is what stops an existing or future job from picking this runner up by
  accident. When jobs are eventually migrated, target all four labels
  (`self-hosted`, `Linux`, `X64`, `citadel-ci`), never run fork PRs here, and
  enable "require approval for all outside collaborators" in repo settings.
- **No Docker socket, no host bind mounts, no published ports.** A job that
  needs `container:` or builds an image cannot run here; keep those on
  GitHub-hosted runners unless a socket-proxy design is explicitly approved.
- **Rootfs is writable** because the runner writes `.runner`, `_diag` and
  `_work`; the container is disposable, so nothing survives a job.
- **No plaintext secret in the repo.** The registration token lives only in
  the process environment. It will show in `docker inspect` for this one
  container — accepted because Docker access on this host is already
  privileged.
- **A manual stop before any job leaves an offline registration.** GitHub
  deletes self-hosted runners that stay offline for 14 days; to clean up now:

  ```sh
  gh api repos/glaborie/citadel/actions/runners --jq '.runners[] | select(.status=="offline") | .id' \
    | while read -r id; do gh api -X DELETE "repos/glaborie/citadel/actions/runners/$id"; done
  ```

## Upgrades

`--disableupdate` means the runner will not self-update. Check
`actions/runner` releases and bump both the version and the digest in
`Dockerfile` — GitHub stops queueing jobs to runners more than 30 days behind.
The digest was resolved 2026-12-01 from GHCR; `latest` was the same manifest.

## Troubleshooting

If `docker pull` fails with `error getting credentials`, this host's
`~/.docker/config.json` names a Windows-only `credsStore`. Use an empty config
for the build without changing the repo:

```sh
mkdir -p /tmp/citadel-docker-config
printf '{}' > /tmp/citadel-docker-config/config.json
DOCKER_CONFIG=/tmp/citadel-docker-config docker compose -f deploy/runner/compose.yaml build
```
