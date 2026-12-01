# Self-hosted GitHub Actions runner for glaborie/citadel.
#
# The base image is version-pinned by digest: actions/runner 2.338.2, resolved
# 2026-12-01 from GHCR (`latest` pointed at the same manifest). Do not loosen
# this to a floating tag. entrypoint.sh registers with --disableupdate, so the
# digest in this file is the only thing that moves the runner version; a new
# release must be promoted here (GitHub requires it within 30 days).
FROM ghcr.io/actions/actions-runner:2.338.2@sha256:6d0b2d80d80f143f77dcb676e50920100bbb547e39e883454d57f45ab8c31300

# The offline suite has tests that shell out to `make -n check`; GitHub-hosted
# runners ship make, this image does not. Install it at build time because the
# job runs unprivileged with no-new-privileges (sudo cannot elevate).
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends make \
 && rm -rf /var/lib/apt/lists/*

# Upstream already drops to an unprivileged `runner` user (uid 1001). State it
# explicitly: if a future base image switches back to root, the build fails.
USER 1001
WORKDIR /home/runner

COPY --chown=1001:1001 entrypoint.sh /home/runner/citadel-entrypoint.sh

ENTRYPOINT ["/home/runner/citadel-entrypoint.sh"]
