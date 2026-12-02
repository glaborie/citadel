# Contributing

Citadel is one person's reference implementation, not a product with a roadmap and a
triage rota. Contributions are welcome as issues and pull requests, and the honest
default for a large change is to open an issue first so the design conversation happens
before the diff.

## Licence of contributions

Citadel is released under the **MIT licence**; see `LICENSE`. Contributions are accepted
under the same terms, inbound matching outbound:

- By submitting a pull request, patch, issue text or documentation change, you agree that
  your contribution is licensed under MIT, and that it may be distributed under those
  terms with the rest of the project.
- **There is no CLA and no copyright assignment.** You keep the copyright in what you
  write; you grant the project the MIT permissions over it.
- Submit only work you have the right to license this way. If a change was produced with
  a third-party tool, or copied or adapted from another project, say where it came from
  in the pull request and confirm its licence permits this use. A copy of code whose
  terms are unknown is the one thing that cannot be merged, however small it is.
- Do not paste a real credential, customer data or other people's personal data into an
  issue, a pull request, a fixture or a trajectory. Use the synthetic values the tests
  already use; `SECURITY.md` covers what to do if you have exposed a live one.

## Workflow

`AGENTS.md` is the handover spec, and it holds the rules the maintainer works to: a
worktree per change, the work claimed on an issue, `make check` green before a push, one
pull request per change, and nothing committed to `master` directly. Follow it for a
contribution and the review has nothing to ask about process.

## What a change has to carry

- **An ADR when a settled decision moves.** The docs in `docs/` are the source of truth;
  if code and docs disagree, the disagreement is the bug. Write the ADR before the code.
- **Tests for the boundary, not just the happy path.** Every control has an allow case, a
  deny case and a red-team case. A missing deny test is treated as a missing control.
- **No new secret surface.** Nothing that must stay secret goes into a fixture, a log
  line, an audit payload, an eval case or the approval console.
- **Pins, not ranges, for anything shipped**: images by digest, model aliases and prompt
  packs by version.

## Security reports

Do not open a public issue or pull request for a vulnerability. Use the private
reporting route in `SECURITY.md`; it is enabled on this repository and it keeps the
report private until there is a fix.
