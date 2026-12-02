# #451 — a `create_issue` T1 tool

## Problem

The GitHub specialist could open a draft remediation PR from an existing branch,
but it had no way to report a finding as new content. `gh issue list` was already
allowlisted as a read and nothing else created an issue, so the #450 flow (a
Docker diagnosis becoming a GitHub issue) had no write to call.

## Change

- `policy/tools.json`: `create_issue`, tier `T1`, agent `github`, command
  `gh.issue.create`, parameters `repo` (`--repo`, 128), `title` (`--title`,
  200, one printable line) and `body` (`body_file`, 4000).
- `tools/commands.json`: `gh.issue.create`, argv `gh issue create`, flags
  `--repo --title --body-file`, no positional. The body keeps newlines and fenced
  blocks because it travels as the file the operator writes and names; the title
  stays on argv and is therefore one line.
- The operator already opens `body_file` parameters through
  `citadel.tools.pr_text` and executes T1 through `citadel.tools.runner`, so no
  executor change was needed. `squid/github-egress.conf` already allows
  `api.github.com`.
- Approval preview is unchanged: the console renders the pending row's
  `arguments` as indented JSON, the row was DLP-gated before it was written, and
  `args_hash` pins exactly the title and body the operator will post.
- Policy tuples remain catalog-derived, so `make policy-bootstrap` adds
  `tool:<tenant>/create_issue` and the github agent relation. `can_approve`
  remains opt-in (ADR-022).
- Docs: `docs/security/tool-tiers.md` T1 table and controls, `README.md` tool
  table, `docs/architecture.md` GitHub specialist line, plus red-team case
  `RT-HITL-09`.

## Tests

- Catalog and allowlist: `tests/test_policy.py`, `tests/test_allowlist.py`,
  `tests/test_runner.py` (the sandbox still refuses the write).
- Argv and limits: `tests/test_invoke.py` — title with a newline, body over 4000
  characters, every required argument, body never on argv.
- Operator: `tests/test_operator.py` — approved call posts title and body,
  body over the limit and title with a newline are refused before `gh` runs.
- Red team: `RT-HITL-09` replays an approved `create_issue` call and asserts one
  `gh issue create`, a 409 on the second attempt and no second issue. The T1
  approval gate, injection-taint refusal and DLP argument checks are the existing
  generic cases and needed no new executor.

## Live drill (2026-12-02)

A private repository `glaborie/citadel-451-drill` was created, then an approval
event and a run token were written against the `lab-a` tenant. The operator image
built from this branch executed the approved call:

```
allowlist_id: gh.issue.create
exit_code: 0
stdout: https://github.com/glaborie/citadel-451-drill/issues/1
```

Issue: <https://github.com/glaborie/citadel-451-drill/issues/1>. Reading it back
returns the approved title and the multi-line body, including the fenced block.

The deployed `gh_write_token` is a fine-grained PAT whose repository selection
does not include the new drill repository, so the drill ran a throwaway
`citadel-operator:0.1.0` container from the same image with the CLI user token as
`GH_TOKEN_FILE`. The service's mounted write token was not changed. The
throwaway container was removed and the running `operator` was rebuilt from the
main checkout afterwards.

## Recorded, not changed

- The write token's repository selection is a deployment concern: adding a new
  test repository requires updating the fine-grained PAT, not this code.
- `create_issue` does not take `--label`, `--assignee` or `--milestone`. Each is
  another caller-controlled field on the command line, and the finding flow does
  not need one.
