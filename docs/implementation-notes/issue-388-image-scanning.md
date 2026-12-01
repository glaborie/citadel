# Issue #388 — every image the stack runs is Trivy-scanned

**Decision:** the `trivy-image` job in `.github/workflows/security.yml` builds and
scans all five images Compose builds — `app`, `operator`, `sandbox`, `fetcher` and
the reranker — instead of `app` alone. The reranker image gained an
`apt-get upgrade` in `docker/reranker.Dockerfile`, because the scan found its
pinned base carried 70 fixable HIGH/CRITICAL OS vulnerabilities.

## Why the reranker needed a Dockerfile change

`app`, `operator`, `sandbox` and `fetcher` all sit on the `runtime` stage, which
runs `apt-get upgrade` so the Debian point releases that fix libzstd1, zlib1g and
the rest are present. The reranker is not: it is
`ghcr.io/huggingface/text-embeddings-inference:cpu-1.8.1` by digest with the model
baked in, and nothing upgraded the OS packages inside it. Nothing could see that,
because no scan looked at the image.

Measured on 2026-12-01 with the Trivy version the workflow pins (v0.70.0,
`--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`):

| image | findings | gate |
| --- | --- | --- |
| `citadel-app:local` | 0 | pass |
| `citadel-operator:local` | 0 | pass |
| `citadel-sandbox:local` | 0 | pass |
| `citadel-fetcher:local` | 0 | pass |
| `citadel-reranker:local`, pinned base | 61 HIGH, 9 CRITICAL | fail |
| `citadel-reranker:local`, with `apt-get upgrade` | 0 | pass |

The 70 were openssl/libssl3/libssl-dev (16), perl-base (8), krb5 (6),
libgnutls30 (5), pcre2 (4), pam (4), apt (2), plus curl, libcurl4, libxml2,
libcap2, libssh2, libnghttp2, libbrotli1, zlib1g and libzstd1 — every one with a
fixed version published.

## Verified

- `docker build --target {app,operator,sandbox,fetcher}` and
  `docker build -f docker/reranker.Dockerfile` all exit 0.
- Trivy on each of the five images exits 0 with the gate flags above.
- The rebuilt reranker still serves: `/health` answered 200 within 8 s, and a
  two-text `/rerank` returned `0.9996 / 0.000013` for the matching and
  non-matching pair.
- `tests/test_workflow_hardening.py::test_every_image_compose_builds_is_trivy_scanned`
  reads the image set from `compose.yaml` (anchors and service blocks), so a new
  image target fails until it is built and scanned. Confirmed by pointing the
  reranker scan at `citadel-app:ci`: the test fails.

## Cost

One job, five builds. `app` builds the runtime; the other three copy layers on
top of it, so their builds are near-free in the job's layer cache. The scans run
sequentially against one shared Trivy cache directory, and each uploads its own
SARIF under its own `category`, because code scanning replaces the previous
analysis for a category.

Measured in Actions on the first run (46665608934): `Supply Chain · Trivy
(images)` took 158 s for five builds, five scans and five uploads, and the whole
Security workflow 2 m 58 s - against 22 s for the Dockerfile config scan it
sits next to.
