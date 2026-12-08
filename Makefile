VERSION ?= 1
.DEFAULT_GOAL := help

.PHONY: help
help:  ## List the targets and what they do
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sort | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

# Targets that need secrets unwrap secrets/citadel.env through sops, so no
# plaintext copy is written to disk. Accepted trade-off for now: the values
# exist in the compose process environment (see docs/security/secrets.md).
.PHONY: up

up:  ## Start the stack, unwrapping secrets, then verify the drift verdict path
	chmod +x scripts/provision-secrets.sh scripts/reconcile-mounts.py
	sops exec-env secrets/citadel.env 'scripts/provision-secrets.sh \
		&& scripts/reconcile-mounts.py \
		&& docker compose up -d --wait --wait-timeout 300'
	bash scripts/post-deploy-check.sh

.PHONY: rebuild

# `up` never builds, so a checkout that has new code keeps running the old
# image until something changes the tag. This is the target to use after a pull.
# `--build` alone trusts the layer cache: it reported "Built" while the containers kept
# running the previous code, which reads exactly like a fix that did not work. `up` has no
# `--no-cache` of its own, so the build is its own step.
#
# `--wait` is what makes the target honest (#280): `up -d` returns 0 once the
# containers exist, so a service whose healthcheck never passes (the reranker OOM
# in #269) left a half-up stack behind a green `make up`.
rebuild:  ## Rebuild images, restart the stack, then verify the drift verdict path
	chmod +x scripts/provision-secrets.sh scripts/reconcile-mounts.py
	sops exec-env secrets/citadel.env 'scripts/provision-secrets.sh \
		&& scripts/reconcile-mounts.py \
		&& docker compose build --no-cache \
		&& docker compose up -d --wait --wait-timeout 300'
	bash scripts/post-deploy-check.sh

# The smell gate's version lives with its hashes, so `make check` and the smell-check
# job cannot drift apart (#41). Blank if the requirements file is malformed, which is a
# loud failure the first time the gate runs.
SMELCHECK_VERSION := $(shell sed -n 's/^smellcheck==\([0-9][0-9.]*\).*/\1/p' \
	.github/requirements-smellcheck.txt)

# hadolint ships no PyPI distribution, so its pin is an image digest rather than a
# requirements file like the smell gate's. The digest is the whole point: a `latest`
# tag would judge the build with whatever was published that morning. This is the one
# gate that needs docker, because the Dockerfiles are the thing under test.
HADOLINT_IMAGE = hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d
DOCKERFILES = Dockerfile docker/reranker.Dockerfile

# OpenFGA CLI pinned by digest; only needed to regenerate the model JSON.
POLICY_CLI = openfga/cli:latest@sha256:7a7f9fb0a27a788a0fa7907eb5fc751c3134ca0776245578308e011606b61091

# Dockerfile hygiene (#229): unpinned apt, a pipe without pipefail, a named
# runtime user, `cd` in a RUN. `hadolint Dockerfile docker/reranker.Dockerfile`
# exits 0 today; with the inline `# hadolint ignore=` reasons, a new finding of
# the suppressed rules fails this target instead of passing silently.
.PHONY: dockerfile-lint
dockerfile-lint:  ## Lint the Dockerfiles with the pinned hadolint image
	docker run --rm -v "$(PWD)":/w -w /w $(HADOLINT_IMAGE) hadolint $(DOCKERFILES)

.PHONY: skills-lock
skills-lock:  ## Re-hash the skill packs after editing (bump their version too)
	uv run python -m citadel.skills

.PHONY: policy-model policy-bootstrap policy-drift

# model.fga is the source of truth; model.json is the generated artifact the
# container loads, so the api image never needs the OpenFGA CLI.
policy-model:  ## Regenerate policy/model.json from model.fga
	docker run --rm -v "$(PWD)/policy:/w" -w /w $(POLICY_CLI) \
		model transform --file=model.fga --output-format=json > policy/model.json

# A one-shot service, not `exec api`: the Keycloak admin password is mounted for
# this run only, and the always-on api never carries it (#273).
policy-bootstrap:  ## Load the OpenFGA model and seed relations
	docker compose --profile tools run --rm policy-bootstrap

# Read-only, unlike the bootstrap: it compares the store with `policy/model.fga`,
# the catalog and the versioned tuple set, so it is safe on a live stack and in
# cron. Exit 1 is drift, 2 is "could not compare" (#277).
#
# The command lives in the script because make rewrites a failed recipe to exit
# 2; the scheduler needs the check's own code (#287).
policy-drift:  ## Report drift between the OpenFGA store and the versioned policy
	bash scripts/policy-drift.sh

# The half of that guard no offline test reaches (#294): the check, sops and
# compose against the running stack. A compose.yaml or image change can break the
# verdict path while `make check` stays green, which is how #287 survived; this is
# the post-deploy step in docs/operations/policy-drift-check.md.
policy-drift-live:  ## Re-run the drift gate on a stack that is already up
	bash scripts/post-deploy-check.sh

.PHONY: migrate

# `postgres-migrate` applies whatever `schema_migrations` does not already
# record on every `up` (#402, #404), so this target exists for the one case
# that bypasses it: a database started some other way. It runs the same
# service, so there is one path to keep correct.
migrate:  ## Re-apply migrations/*.sql to an existing database
	docker compose run --rm postgres-migrate

# #354: the per-service NOBYPASSRLS roles are made by the init scripts, which
# only run on a fresh volume. This target creates them on one that predates
# that change, before Keycloak, Temporal and OpenFGA are recreated. The role
# guard makes it safe to re-run.
db-roles:  ## Create the per-service Postgres roles on an existing volume (#354)
	docker compose exec -T postgres bash /docker-entrypoint-initdb.d/03-service-roles.sh

.PHONY: test

# The offline suite: live tests skip themselves unless CITADEL_LIVE_TESTS is set.
test:  ## Run the test suite (live tests skip themselves)
	uv run pytest

# Coverage-guided fuzzing for the three parsers on a security boundary: the argv
# builder, the allowlist matcher and the DLP rule set. Atheris lives in the `fuzz`
# group so `make check` does not install it. Each target is its own process,
# because libFuzzer owns argv and the corpus; a crash writes the input to
# .fuzz-artifacts/ and libFuzzer replays it on the next run.
FUZZ_SECONDS ?= 30
.PHONY: fuzz

fuzz:  ## Fuzz the argv builder, allowlist matcher and DLP rules (FUZZ_SECONDS=30)
	mkdir -p $(CURDIR)/.fuzz-artifacts
	@set -e; for target in allowlist argv-builder dlp-rules; do \
		echo "fuzzing $$target for $(FUZZ_SECONDS)s"; \
		uv run --group fuzz --quiet python fuzz/fuzz_targets.py $$target \
			-max_total_time=$(FUZZ_SECONDS) -max_len=4096 \
			-artifact_prefix=$(CURDIR)/.fuzz-artifacts/; \
	done

.PHONY: check

# What CI runs, in the same order, plus the smell gate at info severity. The
# smell-check job only fails on warnings, so a warning-only local run lets new
# info-level findings merge; this target is the stricter local gate.
#
# `dockerfile-lint` is the one gate that needs docker. A Dockerfile-only change
# does not touch the Python suite, so before #229 these findings had no gate at
# all: hadolint was run by hand and its output merged as one issue.
check:  ## Run the CI gates locally before a push
	uv run ruff check .
	uv run mypy
	uv run pytest
	$(MAKE) --no-print-directory docs-check
	uvx smellcheck==$(SMELCHECK_VERSION) src/ --min-severity info \
		--baseline .smellcheck-baseline.json --fail-on info
	$(MAKE) --no-print-directory dockerfile-lint

# Two claims a green suite cannot make: the README's measured counts still
# describe compose.yaml and the collected suite (#420), and every relative
# Markdown link resolves. Offline, no extra dependency.
.PHONY: docs-check

docs-check:  ## Check the README counts, the docs index and the relative Markdown links
	uv run python scripts/check-readme-counts.py
	uv run python scripts/check-doc-links.py
	uv run python scripts/check-docs-index.py

.PHONY: ci

# The rest of what the two workflows gate, so a red check is visible before the
# push instead of after the queue. Every tool comes through uv, so nothing is
# installed; the first run fetches bandit, semgrep and zizmor. CodeQL, gitleaks'
# history scan, the SBOM and Grype are not here: they need code scanning, a
# release binary or the runner's vulnerability database. Semgrep and pip-audit
# read the registry and PyPI advisories, so this target needs network.
ci: check  ## Run the CI gates that work offline, then the security scanners
	uv run python -m citadel.evals --gate
	uv run --with 'bandit[sarif]' bandit -r src -ll -ii
	uv run --with semgrep semgrep scan --config=p/python --config=p/security-audit --error
	uv export --format requirements-txt --no-dev --no-hashes -o /tmp/citadel-requirements-audit.txt
	uv run --with pip-audit pip-audit -r /tmp/citadel-requirements-audit.txt --strict
	uvx zizmor .github/workflows

.PHONY: eval

# Deterministic grading of the committed trajectory fixtures.
doctor:  ## Report whether each dependency answers (same as `citadel doctor`)
	@uv run --quiet citadel doctor

run:  ## Start a run: make run TASK="call inspect_containers, then name one container"
	@set -a; . ./.env; set +a; scripts/start-run.py $(if $(RUN_AGENT),--agent "$(RUN_AGENT)") --task "$(TASK)" --wait

run-github:  ## Start a run on the GitHub agent: make run-github TASK="..."
run-github: RUN_AGENT = github
run-github: run

# The sweep task is a reviewed file, not a prompt typed at the keyboard: P1's
# schedule must submit the same bytes this target does (issue #494).
sweep:  ## Post the host-triage sweep: make sweep [SWEEP_REPO=owner/name] [SWEEP_ALIAS=model]
	@set -a; . ./.env; set +a; scripts/start-run.py $(if $(SWEEP_ALIAS),--alias "$(SWEEP_ALIAS)") --task "$$(sed 's|@REPO@|$(or $(SWEEP_REPO),glaborie/citadel)|' deploy/sweep/task.md)"

token:  ## Print a bearer token for the API (curl / HTTP clients)
	@set -a; . ./.env; set +a; scripts/start-run.py --token-only

eval:  ## Grade the committed trajectory fixtures
	uv run python -m citadel.evals

.PHONY: eval-table
eval-table:  ## Print the baseline table as markdown
	uv run python -m citadel.evals --table

.PHONY: eval-gate
eval-gate:  ## Fail when a grader is below its recorded baseline
	uv run python -m citadel.evals --gate

.PHONY: eval-record
eval-record:  ## Record this run as a baseline row (fails rather than rewriting one)
	uv run python -m citadel.evals --record

.PHONY: calibration-sample
# Read the sampled runs back out of the MLflow eval dataset. The dataset id is not
# discoverable by name - MLflow answers {} to every dataset search - so the script reads
# the id the sampler recorded on the eval.sample audit events, then the rows.
.PHONY: eval-samples
mlflow-gateway:  ## Give the AI Gateway one OmniRoute endpoint and point the assistant at it
	@docker cp scripts/mlflow-gateway-bootstrap.py citadel-mlflow-1:/tmp/gateway.py
	@docker exec citadel-mlflow-1 python3 /tmp/gateway.py

mlflow-ui:  ## Open the MLflow UI on loopback:5000 (inspection only, loopback bound)
	scripts/mlflow-ui.sh --on

mlflow-ui-off:  ## Close the MLflow UI sidecar
	scripts/mlflow-ui.sh --off

eval-samples:  ## Read the sampled runs back from the MLflow eval dataset
	mkdir -p $(CURDIR)/.eval-out
	cd $$HOME/projects/citadel && docker compose run --rm --no-deps \
		--user $(shell id -u):$(shell id -g) \
		-v $(CURDIR):/repo:ro -v $(CURDIR)/.eval-out:/out \
		-e PYTHONPATH=/repo/src \
		api python /repo/scripts/read-eval-samples.py $(ARGS)

calibration-sample:  ## Rebuild the judge-calibration sample from the goldens
	uv run python scripts/build-calibration-sample.py

.PHONY: calibration-sheet
calibration-sheet:  ## Write the blind labelling sheet for the human rater
	uv run python scripts/label-sheet.py

.PHONY: calibration-check
calibration-check:  ## Sample, sheet and labels agree with what is committed
	uv run python scripts/build-calibration-sample.py --check
	uv run python scripts/label-sheet.py --check
	uv run python scripts/label-merge.py --check

.PHONY: calibration-judge
calibration-judge:  ## Judge the sample (needs the stack up; records scores, not a verdict)
	# presidio and omniroute publish no host port, so the judge runs inside the
	# network on the worker that already holds the DLP URL and the gateway key.
	docker compose run --rm --no-deps \
		--user $(shell id -u):$(shell id -g) \
		-v $(CURDIR):/repo \
		-e PYTHONPATH=/repo/src \
		worker-orchestrator python /repo/scripts/judge-sample.py \
		--alias $${JUDGE_ALIAS:-openrouter/deepseek/deepseek-v4.1-flash-1017} --version $(VERSION)

# v1 keeps the bare `labels/`; every later version writes `labels-vN/`
# (scripts/label-merge.py:29). Reading the v1 file under VERSION=2 measured the
# previous rubric's pairs and reported its kappa (#416).
CAL_LABELS = $(if $(filter 1,$(VERSION)),labels,labels-v$(VERSION))

.PHONY: calibration-kappa
calibration-kappa:  ## Pair labels with scores and measure kappa per dimension
	uv run python scripts/label-merge.py --version $(VERSION)
	for dim in plan grounding recovery escalation; do \
		uv run python scripts/cohens_kappa.py evals/calibration/$(CAL_LABELS)/$$dim.json || test $$? -eq 2; \
	done

.PHONY: grafana-ui grafana-ui-off

# Grafana is internal-only, and Docker binds no port on an internal network. This
# is the loopback sidecar documented in docs/architecture/metrics.md, the same
# pattern as scripts/mlflow-ui.sh: the UI never joins edge.
grafana-ui:  ## Open Grafana on loopback:13000 through a socat sidecar
	@docker rm -f citadel-grafana-ui >/dev/null 2>&1 || true
	docker run -d --name citadel-grafana-ui --restart unless-stopped \
		--pids-limit 64 --security-opt no-new-privileges \
		--network bridge -p 127.0.0.1:13000:13000 alpine/socat \
		tcp-listen:13000,fork,reuseaddr tcp-connect:grafana:3000
	docker network connect citadel_internal citadel-grafana-ui
	@echo "open http://localhost:13000 (admin / secrets/grafana_admin_password)"

grafana-ui-off:  ## Close the Grafana loopback sidecar
	@docker rm -f citadel-grafana-ui >/dev/null && echo "closed" || echo "already down"

.PHONY: mlflow-bootstrap

# `make up` runs this as a one-shot before any worker starts; the target stays for an
# existing stack whose experiment was removed by hand. Idempotent either way.
mlflow-bootstrap:  ## Create the MLflow traces experiment if it is absent
	docker compose run --rm --no-deps mlflow-bootstrap

# Red-team pack: manifest lint always, case execution once fixtures exist.
# Uses the project venv explicitly so it does not depend on an activated shell.
.PHONY: redteam
redteam:  ## Run the red-team pack: manifest plus executed cases
	.venv/bin/python -m pytest -m redteam -v

# Red-team report: regenerates docs/evals/red-team-report.md from a real run.
.PHONY: redteam-report
redteam-report:  ## Regenerate docs/evals/red-team-report.md
	CITADEL_REDTEAM_REPORT=1 .venv/bin/python -m pytest -m redteam -q

# Live cases: needs the compose stack up (make up) and its .env readable.
.PHONY: redteam-live
redteam-live:  ## Run the live red-team cases (stack must be up)
	CITADEL_LIVE=1 .venv/bin/python -m pytest -m live -v

# One real two-turn completion through the gateway. Runs in the one worker that
# holds the model seam (gateway URL, key secret, detector), and mounts this
# checkout so a worktree's script and package are what run.
.PHONY: model-smoke
model-smoke:
	docker compose run --rm --no-deps \
		-v $(CURDIR):/repo:ro -e PYTHONPATH=/repo/src \
		worker-orchestrator python /repo/scripts/model_smoke.py

# The report as evidence: offline cases plus the live ones. Requires the
# stack; live cases skip loudly when it is not reachable.
.PHONY: redteam-report-live
redteam-report-live:
	CITADEL_LIVE=1 CITADEL_REDTEAM_REPORT=1 .venv/bin/python -m pytest -m "redteam or live" -q

# One worktree per branch; this retires the ones whose work already landed. It
# removes a tree only when its HEAD is an ancestor of origin/master and it has
# no uncommitted changes, and deletes the branch only once its commits are
# confirmed in origin/master. A tree touched in the last 15 minutes is skipped,
# because another session may be in it. ARGS=--dry-run to see the decisions first.
.PHONY: worktree-prune

worktree-prune:  ## Remove worktrees whose branch is already merged
	scripts/worktree-prune.sh $(ARGS)

# The ledger checks the red-team pack depends on, run against a live database:
# the hash chain, and the tool calls that left no event behind. TENANT=lab-b to
# check another one. Non-zero exit on a broken chain or a gap.
.PHONY: audit-verify

audit-verify:  ## Verify a tenant's audit chain and report unaudited tool calls
	uv run python scripts/audit-verify.py $(or $(TENANT),lab-a)

# Two stores answer "what happened" and "what was it asked". The task text is
# only in the Temporal workflow input - which also carries a signed run token,
# so the script removes every credential before printing and the output is safe
# to paste into an issue.
.PHONY: debug-run

debug-run:  ## Print one run's ledger timeline and the task it was given (RUN=<run-id> [JSON=1])
	@test -n "$(RUN)" || { echo "usage: make debug-run RUN=<run-id> [JSON=1]" >&2; exit 2; }
	@uv run --quiet python scripts/debug-run.py --run $(RUN) $(if $(JSON),--json)

.PHONY: debug-report

debug-report:  ## Print one run as a Markdown report (RUN=<run-id>)
	@test -n "$(RUN)" || { echo "usage: make debug-report RUN=<run-id>" >&2; exit 2; }
	@uv run --quiet python scripts/debug-run.py --run $(RUN) --markdown

.PHONY: debug-issue

# Posts a comment through the operator's gh. It writes to an external system and
# a second run adds a second comment, so DRY_RUN=1 prints the body first.
debug-issue:  ## Post a run's Markdown report on an issue (RUN=<run-id> ISSUE=<number> [DRY_RUN=1])
	@test -n "$(RUN)" && test -n "$(ISSUE)" || { echo "usage: make debug-issue RUN=<run-id> ISSUE=<number> [DRY_RUN=1]" >&2; exit 2; }
	@uv run --quiet python scripts/debug-run.py --run $(RUN) --issue $(ISSUE) $(if $(DRY_RUN),--dry-run)
# Retention for the offloaded tool output. Only the body expires: `tool.call` keeps
# the digest, the byte count and the stream, so the record still says bytes existed.
# Needs a DSN that can see every tenant - the app role cannot, by design.
.PHONY: outputs-purge

outputs-purge:  ## Delete stored tool output past its retention period (DAYS=90)
	uv run python scripts/tool-outputs-purge.py $(DAYS)

# The cache invalidates by key rotation (tenant, entitlements, model, policy), so
# this is the explicit purge rotation cannot reach. The delete runs under the
# tenant's RLS context: an operator who names one tenant cannot touch another.
.PHONY: cache-invalidate

cache-invalidate:  ## Delete one tenant's cached answers (TENANT=lab-a)
	@test -n "$(TENANT)" || { echo "usage: make cache-invalidate TENANT=<tenant>" >&2; exit 2; }
	uv run python scripts/cache-invalidate.py $(TENANT)

# Ingestion is a one-shot container: it needs the knowledge mount and the
# GitHub read token, and neither belongs to a long-running service.
.PHONY: ingest

.PHONY: knowledge-sync
knowledge-sync:  ## Regenerate the host inventory, ingest, and prune what the corpus lost or replaced
	@set -a; . ./.env; set +a; uv run --quiet python scripts/knowledge-sync.py --tenant $(or $(TENANT),lab-a) $(ARGS)

ingest:  ## Ingest knowledge/ and CITADEL_INGEST_REPOS into a tenant's collection (TENANT=lab-a)
	docker compose --profile tools run --rm ingest --tenant $(or $(TENANT),lab-a) $(ARGS)
