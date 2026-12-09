# OpenSSF Scorecard: what the published result measures

The scorecard workflow (`.github/workflows/scorecard.yml`) publishes to the
OpenSSF REST API on every push to `master` and weekly, so this is the same data
the badge in the README shows.

Baseline measured on 2026-12-09 at commit `cb68e07`: **7.6**, with
`Packaging`, `Signed-Releases` and `Branch-Protection` returning `-1` (an error,
excluded from the average) and `SAST` at 9.

Result after the changes below, read back at commit `ea121f2`: **7.5**.

The overall number went **down** while the project improved. A `-1` is an error
and is dropped from the average, so it costs nothing; once the same check
returns a real number it counts like every other check. `Branch-Protection` came
back as 4, which is below the mean, so it replaces an excluded check with a
below-average one. That is the check becoming honest, not the repository
getting worse.

## Fixed in the tree

| Check | Before | Cause | Change |
|---|---|---|---|
| SAST | 9 | the CodeQL job was gated on `needs.changes.outputs.python`, so a docs-only merge left master commits unscreened and the check scored a tool that had not run on them | the job now runs on every event |
| Packaging | -1 | nothing was published | `release.yml` builds the five compose images, pushes them to `ghcr.io/glaborie/citadel-*` on a `v*` tag and signs them by digest |
| Signed-Releases | -1 | no tags and no releases | the same workflow attaches the wheel, sdist, compose file, image digests and SBOM to the release, each with a `<asset>.sigstore.json` cosign bundle, plus one `citadel-<version>.intoto.jsonl` SLSA provenance bundle attested by `actions/attest-build-provenance` |

Measured after: `Packaging` **10**, `Signed-Releases` **9**, `SAST` **9**.

Packaging is scored from a **successful run** of a publishing workflow, and
Signed-Releases reads the last five releases, so both stay at their old value
until the first tag after the workflow lands. A cosign bundle scores 8/10 and a
provenance asset scores 10/10: the check looks for any `.intoto.jsonl` asset in
a release, not a matching filename, and the signature it looks for is the first
one it finds, which is why the first release reported "1 signed artifact" while
carrying five bundles.

The score is the rounded-down average of the last five releases, and the check
reports it as *"2 out of the last 2 releases have a total of 3 signed
artifacts"*. v0.4.0 was cut before provenance existed and scores 8, so v0.4.1
takes the check to 9 and 10 arrives when v0.4.0 leaves the five-release window.
Re-cutting v0.4.0 was the alternative and it means moving a published tag, which
is the thing the check exists to discourage.

`SAST` reads *"23 commits out of 27 are checked"*. The four are older than the
CodeQL fix and leave the check's window around 2026-12-23, so no further change
is needed.

The images are pushed under a version tag only, never `latest`: a tag that moves
is a tag a consumer cannot pin.

The provenance is checked, not assumed. `gh attestation verify
citadel-0.4.1-py3-none-any.whl -R glaborie/citadel` exits 0 against the
repository's attestation store, and the same command with `--bundle` against the
attached `citadel-0.4.1.intoto.jsonl` alone exits 0, with the signing
certificate naming
`github.com/glaborie/citadel/.github/workflows/release.yml@refs/tags/v0.4.1`.

## Fixed in repository settings, not in the tree

`Branch-Protection` returned `-1` with *"some github tokens can't read classic
branch protection rules"*. The rule is real: the action's `GITHUB_TOKEN` cannot
read classic protection, and the repo had no ruleset for the reader to fall back
on (`gh api repos/glaborie/citadel/rulesets` returned `[]`). Repository rulesets
are readable without admin, so one active ruleset is enough to score the branch
even while classic protection stays in place.

The ruleset below mirrors the classic protection that was already set on
`master` (`strict` status check `check`, stale-review dismissal, conversation
resolution, no force push, no deletion) and gives the repository admin a
bypass, because the classic protection had `enforce_admins: false`.

```bash
gh api -X POST repos/glaborie/citadel/rulesets --input - <<'JSON'
{
  "name": "master protection",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["refs/heads/master"], "exclude": []}},
  "bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}],
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "required_status_checks", "parameters": {
      "strict_required_status_checks_policy": true,
      "required_status_checks": [{"context": "check", "integration_id": 15368}]
    }},
    {"type": "pull_request", "parameters": {
      "required_approving_review_count": 0,
      "dismiss_stale_reviews_on_push": true,
      "require_code_owner_review": false,
      "require_last_push_approval": false,
      "required_review_thread_resolution": true
    }}
  ]
}
JSON
```

`integration_id: 15368` is GitHub Actions; a status check without it would never
be satisfied.

Measured after: **4**, with four warnings left. `Branch-Protection` is capped
for a solo repository, because every remaining point needs an approval from
someone other than the pull request's author:

- `required_approving_review_count: 1` — the author cannot approve their own PR
- codeowner review — same, plus a `CODEOWNERS` file that names the same person
- last-push approval — the author is the last pusher
- "branch protection settings apply to administrators" — only satisfied by
  removing the admin bypass, which then leaves those three rules with no way
  through

So 4 is the ceiling until a second person has merge rights. `Code-Review` is
held by the same constraint.

## Still open, and why

| Check | Score | Why it is not a code change |
|---|---|---|
| Maintained | 0 | the repository is under 90 days old (created 2026-11-23); it clears around 2027-02-21 |
| Code-Review | 0 | 0 approved changesets. Self-approval does not count, so this needs a second reviewer |
| Contributors | 0 | no organisation or company behind it |
| CII-Best-Practices | 0 | an OpenSSF Best Practices questionnaire, claimed by hand at bestpractices.dev |

The remaining zeros are structural rather than technical: two need a second
person or an organisation, one is a clock, one is a form. With `Packaging` and
`Signed-Releases` filled in, the ceiling for a solo maintainer here is about
9.0.
