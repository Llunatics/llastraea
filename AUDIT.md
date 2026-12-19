# Audit — llastraea

Audit process used here: audit → fix → re-audit → verdict. All checks
below were run against the code in this repository.

## Round 1 — initial audit

Findings, all fixed:

1. **Test fixtures polluted the tool's own scan.** Test files contained
   literal example credentials and a private-key header, so scanning the
   repository itself returned Guilty. Fixed by splitting secret literals
   in test source (values are built at runtime), and by allowlisting
   vendor documentation examples such as `AKIAIOSFODNN7EXAMPLE`.
   Re-audit: self-scan now returns Trusted, 94/100 (only missing README
   and CI findings, which this audit also resolves by adding the README).
2. **Title panel truncated long targets.** The header sliced the target
   to the panel width instead of shortening it in the middle. Fixed with
   a middle-shortening helper that keeps the start and end visible.
3. **Panel padding broke with ANSI colours.** Padding was calculated on
   the coloured string, not the visible text. Fixed by padding on the
   plain-text length.
4. **Signed-commit finding was noisy for tiny histories.** A repository
   with a single unsigned commit was flagged. Fixed: the finding only
   fires when at least five commits were sampled.

## Round 2 — adversarial re-audit

All passed, no changes required except the README install note:

- Malformed `pyproject.toml` and `package.json`: no crash, valid JSON
  output, exit code 0.
- False positives: `password = 'changeme123'`, `api_key =
  'example-key-123'`, and short passwords produce no secrets findings.
- Binary files and files over 1 MiB are skipped, not crashed on.
- Git history: a credential committed and later removed is still
  flagged from history, the value is masked in output, and the exit
  code is 1 (Guilty).
- Piped output contains no ANSI escape codes; TTY rendering does.
- Unknown PyPI package name exits 2 with a plain error, no traceback.
- Install from a virtualenv works: `llastraea --version` prints
  `llastraea 1.0.0`, and a clean fixture scores 100/100.

One install note was corrected in round 2: the system Python on the
build machine is externally managed (PEP 668), so the README now shows
a virtualenv install instead of a plain `pip install .`.

## Round 3 — Tuesday audit (2026-10-27)

Independent audit of the Monday build; 8 findings, all fixed, each
with a regression test (suite 17 → 25):

1. **Extras without a version were not flagged unpinned.**
   `requests[security]` parsed to spec `[security]`, which is
   non-empty, so the unpinned check passed it. Fixed: extras are
   stripped in `parse_requirement`, so bare-name-with-extras counts
   as unpinned like a bare name.
2. **Placeholder check had substring false negatives.** A credential
   merely containing a placeholder word was dismissed:
   `MySecretKey99` contains `secret`, `contest-token-…` contains
   `test` and `token`. Fixed: only the first word counts
   (`example-key-…`, `changeme123`, `test-key-…` still placeholders).
3. **PyPI marker-only dependencies were not flagged unpinned.**
   `requests; python_version > "3.8"` passed because the `>` in the
   marker looked like a version operator, and the dependency name
   itself came out as `requests;`. Fixed: markers and extras are
   stripped before the version-operator check, and the name is
   parsed with a regex.
4. **Terminal injection via PyPI summary.** A summary containing ESC
   bytes and newlines was printed verbatim into piped text output.
   Fixed: text and Markdown renderers strip control characters from
   targets, notes, messages, evidence, and remediation. JSON output
   was already safe (`json.dumps` escapes control characters).
5. **Terminal injection via crafted filenames.** A file named with
   ESC bytes holding a real-format secret printed raw ESC bytes in
   piped output. Fixed by the same renderer filter (finding 4).
6. **Unwritable `--output` produced a traceback.** Fixed: OSError
   on write is now a clean `error:` message with exit code 2.
7. **Malformed `pyproject.toml` hallucinated dependencies.** The
   regex fallback parsed any quoted string in the file when the word
   `dependencies` appeared anywhere, including comments, inventing a
   `requests` dependency. Fixed: with a real TOML parser available,
   malformed TOML yields no dependencies; the regex fallback (kept
   for Python 3.10) only reads strings inside an explicit
   `dependencies = [...]` list.
8. **Licence detection walked into `.venv`.** A LICENSE inside
   `.venv` was reported as the project's licence. Fixed: the finder
   now skips `.venv`, `venv`, `dist`, `build`, `.tox`, and `.eggs`
   like the other trials, and no longer stops after the first
   subdirectory. The deps walker skips the same directories.

Also fixed along the way: the first version of the new regression
test itself contained literal credential-assignment lines, which
tripped the tool's own self-scan (67/Caution); the values are now
built at runtime, and self-scan is back to 94/Trusted.

Cases that passed unchanged: target-is-a-file (clean rc 2),
non-UTF-8 git author names (no provenance crash), binary and
oversized files, and the full Round 2 adversarial set (re-run via
the suite). One doc correction: the deps note and README sample
no longer promise PyPI version checks from `--check-latest`, which
is a documented no-op.

Re-audit: 25/25 tests green in the working tree and in a fresh
copy; self-scan 94/Trusted (only the known single-contributor and
no-CI low findings).

## Round 4 — entropy detection for unknown formats (v1.1.0, 2026-12-11)

Upgrade, not an audit fix: the secrets trial no longer stops at known
credential formats. A value assigned to a secret-looking name whose
Shannon entropy looks machine-generated (at least 20 characters, at
least 4.2 bits/char, or at least 32 hex characters at 3.5 bits/char)
is flagged at medium severity, masked, with the entropy in evidence.

False-positive fences, each covered by a test: non-secret names
(`password_hash`, `public_key`, `token_type`, `cache_key`,
`secret_name`, `session_id`), hash-shaped values (`sha256:...`,
integrity strings, UUIDs), lockfiles by name (working tree and git
history, via the diff's file header), URLs, paths, environment and
template references, placeholders, keyboard walks (including
concatenated rows, caught by an adjacency ratio), and low-entropy
passphrases. A value already reported by a known-format pattern on
the same line is not double-counted. Comparison lines
(`client_secret == ...`) do not match. A 0.9 MB single-line file
scans in about 0.1 s, so the assignment regex has no pathological
case at the 1 MiB file cap.

Field check: the secrets trial was run over every sibling repository
in the workspace. The only entropy finding was a real Vercel OIDC
token in a gitignored `.env.local` — a true positive in the working
tree, not committed to history. No other repository produced an
entropy finding.

Re-audit: 34/34 tests green (25 existing + 9 new); self-scan still
94/Trusted with no secrets findings.

## Round 5 — Saturday audit of v1.1.0 (v1.1.1, 2026-12-12)

Independent audit of the entropy upgrade; 5 findings, all fixed, each
with a regression test (suite 34 → 39):

1. **The assignment regex was quadratic on single-token lines.**
   Round 4's performance claim covered a 0.9 MB line of assignments,
   not a line that is one long token: a 20k-character hex blob took
   11 s, so a file near the 1 MiB cap with a long minified or
   embedded-blob line would hang the scan for minutes. The name part
   now has a lookbehind and a 64-character bound, which keeps
   matching linear (1M-character token: 0.08 s) while still matching
   `2FA_SECRET`, `--client-secret=...`, and `_client_secret`.
   Entropy checks also skip values over 8 KiB — a blob, not a
   credential.
2. **Concatenated names were invisible.** `CLIENTSECRET`,
   `AUTHTOKEN`, and `privatekey` have no token boundary to split on,
   so they never counted as secret context. A sensitive word inside
   one token now counts, fenced against `secretary`, `tokenizer`,
   and identifier endings (`clientsecretid`, `passwordhash` stay
   quiet).
3. **A non-secret word anywhere vetoed the name.**
   `webhook_signature_secret` was dismissed because of `signature`.
   Now only the head noun vetoes: `password_hash`, `token_type`,
   `secret_name`, and `session_id` still point at non-secrets, while
   a sensitive head wins.
4. **`0x`-prefixed hex and base32 secrets missed their thresholds.**
   A `0x` private key was judged as mixed-alphabet and could not
   reach 4.2 bits/char; a random 32-character base32 TOTP secret
   samples around 4.1. Both now have their own threshold, like hex
   already did.
5. **Bearer headers and subscript assignments were not scanned.**
   `Authorization: Bearer <unknown>` has no assignment to anchor on,
   and `os.environ["CLIENT_SECRET"] = "..."` did not match the
   assignment shape; unquoted values containing `:` were truncated.
   All three now reach the entropy check, masked like everything
   else.

Cases that passed unchanged: the full Round 2–4 adversarial set,
self-scan 94/Trusted with no secrets findings, and a false-positive
sweep over every sibling repository — the only medium finding is
still the known true positive in a gitignored `.env.local`, with no
new findings from the wider name and bearer rules.

## Round 6 — `--check-latest` implemented (v1.2.0, 2026-12-18)

Upgrade, not an audit fix: the flag that Round 3 documented as a no-op
now works. With `--check-latest`, the dependencies trial asks PyPI
(Python manifests) and the npm registry (`package.json`) for the latest
release of each dependency whose spec names a concrete version — Python
`==`/`===`/`~=`, npm exact/caret/tilde/x-ranges — and flags major lag
at medium severity and minor lag at low. Patch lag is not reported.
Open ranges (`>=2.0`, `*`, `latest`) and URL/git/file/workspace specs
are never queried: they install newer releases anyway, so an
"outdated" verdict on them would be wrong. The same check runs over
`requires_dist` in PyPI-package mode.

Fences, each covered by a test (suite 39 → 54, fetcher injected so no
test touches the network): the default run makes no registry calls at
all; a fetch failure, a private package, or a garbage registry version
counts as "could not be checked" in the trial note, never as a finding;
registry version strings are validated before they can reach output
(a version carrying ESC bytes is rejected, not echoed); dependency
names are validated and URL-quoted, redirects off `pypi.org` /
`registry.npmjs.org` or down to plain HTTP are refused, responses are
size-capped (16 MiB PyPI, 8 MiB npm), each query times out at 5 s, and
at most 100 queries are made per run (8 in parallel, output order
unchanged). Wildcard pins (`==2.*`, `1.x`) are judged only on the
components they name. De-duplication is now per ecosystem, so the same
name in a Python manifest and in `package.json` is checked against
both registries instead of silently dropping one.

Live check against the real registries: a fixture pinning
`requests==2.31.0`, `react ^17.0.2`, and `lodash 4.17.21` (plus an
open `flask>=3.0`, correctly not queried) reported all three behind —
react a major version, requests and lodash a minor — with the current
latest versions from PyPI and npm. Self-scan unchanged at 94/Trusted.

## Round 7 — Saturday audit of v1.2.0 (v1.2.1, 2026-12-19)

Independent audit of the `--check-latest` upgrade; 6 findings, all
fixed, each with a regression test (suite 54 → 59):

1. **Minor-lag false positives for ranges that float across minors.**
   `~=2.31` is `==2.*` and `^17.0.2` is `<18.0.0` — both already
   install the newest minor in their major, yet a newer minor was
   flagged as outdated. `declared_version` now reports whether the
   spec is bound at the minor (`==2.31.0`, `~=2.31.0`, `==2.31.*`,
   `~1.2.3`, `^0.2.3`, `1.2.x` are; `~=2.31`, `^17.0.2`, `==2.*`,
   `~1`, `1.x` are not), and minor lag is only judged for bound
   specs. Major lag is unchanged: every bounded spec prevents the
   next major. Live re-check: `requests~=2.31` no longer flagged
   against 2.34.x, `react ^17.0.2` still major-behind 19.3.1,
   `flask==3.0.0` still minor-behind 3.1.3.
2. **A hostile manifest aborted the whole scan.** A version component
   with thousands of digits (`requests==999…9.0`, likewise npm) hit
   Python's int-conversion limit and killed the run with an error
   instead of a verdict. Components over ten digits now parse as
   "not a concrete version" and the rest of the scan proceeds.
3. **Parenthesised `requires_dist` pins were never checked.**
   `requests (==2.31.0)` — the legacy form PyPI metadata can still
   carry — parsed to spec `(==2.31.0)`, which no operator matched, so
   Round 6's claim that the check runs over `requires_dist` missed
   those pins. The parentheses are now stripped in
   `parse_requirement`.
4. **npm exact pins written `=1.2.3` were never checked.** Valid
   semver, previously unrecognised; now treated as the exact pin it
   is.
5. **De-duplication could hide a pin behind an open range.** The
   first manifest in walk order won per (ecosystem, name), so a root
   `requests>=2.0` silently hid a `requests==2.31.0` pin in a
   sub-manifest from the outdated check. A spec naming a concrete
   version now wins over an open range.
6. **Registry fetch had no total deadline.** The 5 s socket timeout
   is per-recv, so a slow-drip body could hold a query open
   indefinitely. The body is now read in chunks against a monotonic
   deadline (30 s at the default timeout), on top of the size cap.

Observed, deliberately not changed: a PEP 440 epoch transition
(`==2.0` pinned, latest `1!1.0`) is not flagged, because epochs are
dropped before comparison; compound specs with an exact clause
(`==2.31.0,<3`) are still skipped as ranges. Self-scan is 91/Trusted
(the signed-commits low now fires as sampled history reached five
commits; it was 94 when history was shorter).

## Verdict

**Pass.** 59 unit tests green. Adversarial cases above pass. No secret
value leaks into text, JSON, or Markdown output in any tested case.
Known limits are stated in the README: pattern-plus-entropy secret
detection is not proof of absence, typosquat flags are signals, and
provenance signals describe activity, not quality.
