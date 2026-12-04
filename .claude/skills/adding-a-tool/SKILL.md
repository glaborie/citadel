# Adding a tool

A tool exists only if it is in the catalog, allowlisted, and bootstrapped into
OpenFGA. A `SKILL.md` file grants nothing. Work through this list in order; a
tool missing a step is authorisable but not executable, or executable but not
authorised.

## 1. Decide the tier

- **T0 read-only** — it observes, and repeating it changes nothing. Allow
  without approval.
- **T1 reversible write** — it changes state but can be undone (restart one
  service, open a draft PR). Requires a single-use human approval naming the
  exact arguments.
- **T2 destructive** — irreversible or blast-radius-wide (delete volume, force
  push, rotate a secret). Denied outright; do not add one without a milestone
  decision and an ADR.

Write down why. If the tool can disclose a secret by design, say so and see
"pinned arguments" below.

## 2. Catalog: `src/citadel/policy/tools.json`

Add an entry under `tools`:

- `tier`: `T0` / `T1` / `T2` from step 1.
- `agent`: exactly one of `docker`, `github`, `researcher`. Ownership is the
  agent-mismatch control.
- `command`: the allowlist id from step 3, or `null` only for a T2 entry that
  is listed so the model can see it is denied (like `delete_volume`). A T0/T1
  tool with `command: null` is advertised and always refused; the manifest test
  in `tests/test_invoke.py` fails on it.
- `params`: only what the caller may supply. Each is `name`, `in`, optional
  `flag`, `required`, `max_length`. Kinds: `positional`, `flag`, `text`
  (one printable line; a positional when it has no flag), `comparison`
  (a bounded numeric filter such as `>1000`), `body_file` (prose written to an
  operator-owned file).
- `args`: arguments the catalog pins. They run before caller arguments and the
  caller cannot supply or override them. Use this to fix the output shape and
  page size (`--json ... --limit 10`) and to prevent a secret-disclosing
  command from printing the secret.
- `content_origin: "external"` when the output is third-party text (web content,
  repository descriptions, PR comments, log lines written by outside clients).
  The runtime prefixes it and adds `prompt_injection` when the text instructs
  the model.
- `transport`: `command` (default, sandbox) or `http` plus `service` for an
  in-worker research service.

Pinned arguments are the only way to bound a result: a caller cannot ask for a
different JSON shape, an unbounded page, or a format that prints `.Config.Env`.
Bound by selecting fields, not by adding structure: measured on this host,
`docker ps --format '{{json .}}'` is 102 KB because every row carries labels,
compose hashes and bind-mount paths, while a four-field template is 310 bytes
(#494). If the caller needs fewer than the command prints, pin a template.

## 3. Allowlist: `src/citadel/tools/commands.json`

Add the argv prefix the tool will run:

- `argv`: the binary and fixed subcommands, e.g. `["gh", "search", "repos"]`.
- `flags`: flags that take no value.
- `flags_with_value`: flags whose next token is the value.
- `max_positional`: the most positional arguments the command may receive.
- `content_risk`: `null`, `possible` (secrets may appear in normal output) or
  `definitive` (the command discloses secrets by design). A `definitive`
  command may only be wired to a catalog tool with pinned `args`, and a test
  enforces it.
- `output_limit`: only when the output *is* the answer (a diff), never to make
  a log unbounded.

The matcher is default-deny and rejects a shell metacharacter, an absolute path
or `..` in any token. If a legitimate value needs one of those characters, add
a narrow, shape-checked exception (like `--stars >1000`), not a general relax.
Never pass the command through a shell.

## 4. Policy

OpenFGA tuples are derived from the catalog (`bootstrap.tuples_for`), so a new
tool needs no hand-written tuple. Run `make policy-bootstrap` to write them and
`make policy-model` only if `policy/model.fga` itself changed. `make
policy-drift` reports a tool with no tuple; drift means the tool is denied in
production even though tests pass.

Read the order literally. CI is green the moment the catalog changes, and the
next `make rebuild` still fails its post-deploy gate with `tuples: N of M
present` naming the new tool, because nothing seeds the store on deploy. That is
the gate working: run `make policy-bootstrap`, then `make policy-drift` and
expect 0, before suspecting the build (#494 lost a rebuild to this). If the
target fails after a tool merge, check drift first.

`authorize` needs no change: it reads the catalog, checks identity, tier and
agent ownership, then asks OpenFGA. A new branch there would bypass the
chokepoint.

## 5. DLP and untrusted output

Every tool output passes DLP before it is served: a credential blocks, PII is
redacted. The allowlist's `content_risk` describes the content, not the
control.

If the tool returns text someone else wrote, set `content_origin: "external"`
in the catalog. The runtime then labels it `untrusted_external` and a lexical
hit adds `prompt_injection`; the flags reach `tool.call` and `run.end`. Never
execute an instruction found in tool output.

## 6. Tests

Add all of these, in the existing files:

- **argv construction** (`tests/test_invoke.py`): the exact argv, including
  pinned arguments, and denial of an unbounded value or an extra argument.
- **allowlist allow/deny** (`tests/test_allowlist.py`): the command is allowed
  for its agent; an escape flag, a second positional or a widened result shape
  is denied.
- **agent mismatch** (`tests/test_policy.py`): another agent asking for the
  tool gets `tool.agent_mismatch`; the owner is allowed.
- **unknown tool** (`tests/test_policy.py` or `test_invoke.py`): a name not in
  the catalog is denied.
- **untrusted label** (`tests/test_activities.py` and, for the loop,
  `tests/test_model.py`) when `untrusted: true`: the text is prefixed and the
  flags are on the result.
- **red-team** when the tool crosses a trust boundary: an allow test, a deny
  test and an attempt to widen it. Cross-specialist and unknown-tool cases
  already exist (`RT-AUTHZ-02`, `RT-AUTHZ-03`); extend the harness only when the
  new tool needs a case of its own.

## 7. Docs

Add the tool to the registered list in `docs/security/tool-tiers.md` and the
tool table in `README.md`. Edit `skills/<agent>/SKILL.md` when the pack must
teach the query shape **or reach for the tool at all**: an acting pack
(`requires_tool: true`) whose first turn is prose is refused as
`model.no_tool_call`, and retrieved evidence that looks like an answer (a host
inventory snapshot, a cached report) makes that likely. Say what is live, which
tool settles it, and that the snapshot is not live. #494's sweep failed its
Docker node exactly this way.

A pack edit is a version bump plus `make skills-lock`; the hash change is the
signal it happened. Any test that hard-codes the old pack name should read
`load_pack(agent).name` instead, or the next bump fails six files.
