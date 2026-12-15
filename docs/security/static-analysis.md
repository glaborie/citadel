# Static analysis: the suppressions, and why each is honest

`.github/workflows/security.yml` runs Bandit, Semgrep (`p/python` + `p/security-audit`,
with `--error`), CodeQL (`security-extended`), Gitleaks, pip-audit, an OSV-Scanner
pull-request diff gate (#517), zizmor and a SBOM/grype pair. Findings land in code
scanning under one alert per tool, so an exception has to be visible there.

Suppressions in `src/` and `scripts/` name the rule they silence and are justified
here. The first one, in `src/citadel/research/fetch.py`, is:

```python
# src/citadel/research/fetch.py
# nosemgrep: python.lang.security.audit.httpsconnection-detected.httpsconnection-detected
connection: http.client.HTTPConnection = http.client.HTTPSConnection(
```

## Why it is there

The rule warns that `HTTPSConnection` may not verify TLS, because the API changed across
Python releases and older versions did not verify by default. Both halves of that premise
are false here:

- the context is `ssl.create_default_context()`, so certificate and hostname verification
  are on (`verify_mode == CERT_REQUIRED`, `check_hostname is True`);
- the protocol floor is explicit, `ssl.TLSVersion.TLSv1_2`;
- the socket is dialled at an address `urlguard.check()` already approved, and the verified
  hostname is passed separately as `server_hostname`.

That last point is why the connection is hand-rolled rather than `urllib.request.urlopen`:
`urlopen` resolves the name again at connect time, so a short-TTL answer could swap in an
internal address between the guard's check and the connect. Pinning the socket to the
checked address is the SSRF defence; the linter sees the cost of that decision, not the
reason for it.

`tests/test_static_analysis_suppressions.py` holds the reasoning in executable form: the
context really does verify, the suppression names its rule, and no other bare `# nosemgrep`
enters `src/` or `scripts/`.

## Verifying it, and re-verifying after an upgrade

```bash
uv run --with semgrep semgrep scan \
  --config=p/python --config=p/security-audit \
  src/citadel/research/fetch.py
```

Expect `0 findings`. A scan that reports nothing proves nothing on its own, so check that
the scanner is awake: copy the file, delete the `nosemgrep` line, and confirm the rule
fires on the copy.

```bash
sed 's/# nosemgrep.*//' src/citadel/research/fetch.py > /tmp/fetch-unsuppressed.py
uv run --with semgrep semgrep scan --config=p/python --config=p/security-audit \
  /tmp/fetch-unsuppressed.py   # expect: 1 finding, httpsconnection-detected
```

If the rule stops firing on the unsuppressed copy, the rule was renamed or removed and the
suppression is dead weight: delete it rather than leaving a comment that means nothing.

## Rules for a new suppression

1. Name the rule id. A bare `# nosemgrep` also hides any other rule matching that line, so
   the next finding arrives silently.
2. Write the reason next to it, and add a line here.
3. If the reason is a test's behaviour rather than the code's, say so.

The suppression count is asserted, so a second one shows up in review as a change to a test
rather than as a quiet comment.

## `scripts/mlflow-gateway-bootstrap.py` — `dynamic-urllib-use-detected`

```python
# nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
with urllib.request.urlopen(request, timeout=60) as response:
```

The rule warns that `urllib` accepts `file://`, so a URL an attacker controls could read
local files. This URL cannot be attacker-controlled: the host and scheme are the module
constant `BASE` (`http://127.0.0.1:5000`) and every path is a literal in the file. No
argument, environment variable or response value reaches the URL, so there is nothing to
name and nothing to validate. Every connection in the script goes through this one call
site, which is what keeps that claim checkable by reading four lines instead of the file.

The same rule is suppressed in `scripts/read-eval-samples.py`, `scripts/start-run.py` and
`src/citadel/cli/http.py` for the same reason: every URL is built from operator
configuration or a fixed base plus a validated path, never from untrusted input.

## Semgrep Code platform rules (`semgrep ci`) — triaged false positives

`semgrep ci` uses the Semgrep Code platform policy, which carries more Pro rules than
`security.yml`'s `p/python` + `p/security-audit`. Each of these findings is named inline
so a new rule matching the same line still appears, and each was checked against the code:

- **SQL in `src/citadel/api/app.py` and `src/citadel/migrate.py`:**
  `python.fastapi.db.generic-sql-fastapi.generic-sql-fastapi`,
  `python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query`,
  `python.lang.security.audit.formatted-sql-query.formatted-sql-query`. Caller values are
  `%s` bound parameters. The only interpolated SQL is the module constants `RUN_CLAUSES`
  and `LEDGER` and the result of `order_by()` (`src/citadel/reads.py`), which returns only
  values from the `RUN_SORTS` and `AUDIT_SORTS` dictionaries and a direction forced to
  `ASC` or `DESC`. The migrator's `conn.execute(migration.path.read_text())` runs only the
  repository's checksum-locked migration files.
- **Command in `src/citadel/tools/runner.py`:**
  `python.django.security.injection.command.subprocess-injection.subprocess-injection`,
  `python.fastapi.os.tainted-os-command-stdlib-fastapi.tainted-os-command-stdlib-fastapi`.
  The call uses `shell=False` with an argv list. `build_argv()` builds the list from the
  catalog and `allowlist.match()` re-validates the binary prefix, permitted flags,
  positional count and every token against shell metacharacters, absolute paths and `..`.
  `_child_env(argv[0])` only decides whether an allowlisted `gh` binary receives
  `GH_TOKEN`.
- **HTML in `src/citadel/ui/app.py`:**
  `python.django.security.injection.raw-html-format.raw-html-format`,
  `python.flask.security.audit.directly-returned-format-string.directly-returned-format-string`,
  `python.fastapi.web.tainted-direct-response-fastapi.tainted-direct-response-fastapi`.
  Every interpolated value goes through `_esc()` (`html.escape(..., quote=True)`) or is an
  already-escaped cell. The one deliberate raw-HTML path renders prose through
  `MarkdownIt("commonmark", {"html": False})` with images disabled and markdown-it's own
  link-scheme validation. Responses also carry `Content-Security-Policy:
  default-src 'none'`, `X-Frame-Options: DENY` and `nosniff`.
- **JWT in `src/citadel/ui/app.py`:**
  `python.jwt.security.audit.jwt-exposed-data.jwt-python-exposed-data`. `_sign()` builds
  the console session cookie: a signed (not encrypted) HS256 cookie carrying the user's
  own Keycloak access and refresh tokens. The cookie is `HttpOnly`, `Secure` and
  `SameSite=Lax`; anyone able to read the payload already holds the session credential.
  Moving the session to a server-side store would remove this suppression but is not
  required for v0.1.
- **Import in `src/citadel/routing.py`, `src/citadel/tools/registration.py`,
  `src/citadel/tools/allowlist.py`, `src/citadel/policy/catalog.py`,
  `src/citadel/model_routing.py` and `src/citadel/policy/version.py`:**
  `python.lang.compatibility.python37.python37-compatibility-importlib2`. The rule warns
  that `importlib.resources` needs Python 3.7+. The project targets Python 3.12+ and does
  not support older runtimes.

`tests/test_static_analysis_suppressions.py` asserts that these named suppressions stay
in place and remain documented here.

## Why the suppression is also stripped from the SARIF

Suppressing the finding in source is half the job. Semgrep honours `# nosemgrep` - it
reports `Ran 211 rules on 207 files: 0 findings` - and still writes the result it suppressed
into the SARIF, marked `suppressions: [{"kind": "inSource"}]`. Code scanning does not read
that field, so the justified exception arrived as an open alert (#42) whose line (88) is one
below the comment that silences it. Two alerts came of it, one for each line the rule has
been reported against.

So `security.yml` runs `scripts/strip-suppressed-sarif.py` between the scan and
`upload-sarif`. The filter removes only results carrying a `suppressions` entry, keeps the
schema and the rule metadata, and does nothing when the scan failed before writing a file -
the SARIF uploaded is the set of findings the scan stands behind.

A green CLI count and a green Security tab are two different claims. The one that reaches
code scanning is the file, not the exit code.

## Why a fork's pull request skips the upload

`security-events: write` is not granted to a pull request from a fork: that run holds a
read-only token whatever the job declares. So `upload-sarif` failed there on every push
and failed `Security · Gate` with it, over a finding no change from the fork could clear
(#460). Each upload step now carries the same guard, `github.event_name != 'pull_request'
|| github.event.pull_request.head.repo.full_name == github.repository`, so the scan still
runs and still reports in the log while the upload is skipped. The guard is asserted for
every `upload-sarif` step by `tests/test_workflow_hardening.py`, so a new upload that
forgets it fails the suite rather than the gate.
