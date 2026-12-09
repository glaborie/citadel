# OpenSSF Scorecard: what the published result measures

The scorecard workflow (`.github/workflows/scorecard.yml`) publishes to the
OpenSSF REST API on every push to `master` and weekly, so this is the same data
the badge in the README shows.

Measured on 2026-12-09, commit `cb68e07`: **7.6**.

## Fixed in the tree

| Check | Before | Cause | Change |
|---|---|---|---|
| SAST | 9 | the CodeQL job was gated on `needs.changes.outputs.python`, so a docs-only merge left master commits unscreened and the check scored a tool that had not run on them | the job now runs on every event |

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

## Still open, and why

| Check | Score | Why it is not a code change |
|---|---|---|
| Packaging | -1 | nothing is published. A `docker/build-push-action` to GHCR with one green run scores it |
| Signed-Releases | -1 | no tags and no releases. Needs a release on a tag with a cosign or SLSA attestation asset |
| Maintained | 0 | the repository is under 90 days old (created 2026-11-23); it clears itself |
| Code-Review | 0 | 0/15 changesets approved. Self-approval does not count, so this needs a second reviewer |
| Contributors | 0 | no organisation or company behind it |
| CII-Best-Practices | 0 | an OpenSSF Best Practices questionnaire, claimed by hand at bestpractices.dev |

Two settings would raise `Branch-Protection` further and were left alone on
purpose: `required_approving_review_count: 1` and `required_linear_history`.
The first blocks a solo maintainer, the second blocks the merge commits this
repository uses.
