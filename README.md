# llastraea

A command-line trust court for open-source projects. Give it a local
project directory or a PyPI package name and it returns a verdict, not a
raw list of findings: each charge is tried on its own evidence, and the
final score is explained by the trials behind it.

llastraea is written in Python with no third-party dependencies. It works
offline for local directories and does not upload code anywhere. The one
opt-in exception is `--check-latest`, which sends dependency names (and
nothing else) to PyPI and the npm registry.

## Install

```bash
git clone https://github.com/Llunatics/llastraea
cd llastraea
python -m venv .venv
.venv/bin/pip install .
```

Or run it without installing, from the repository root:

```bash
python -m llastraea <path>
```

Requires Python 3.10 or later.

## Usage

```bash
# Judge a local project
llastraea /path/to/project

# Judge a PyPI package (metadata only, no source scan)
llastraea requests

# Machine-readable output
llastraea /path/to/project --format json --output verdict.json

# Markdown report
llastraea /path/to/project --format markdown --output verdict.md

# Also flag pinned dependencies a major/minor release behind the
# latest PyPI/npm version (network; off by default)
llastraea /path/to/project --check-latest
```

Exit code is `0` unless the overall verdict is Guilty, in which case it
is `1`. This makes the tool usable in scripts and CI: a Guilty verdict
fails the step.

### Sample output

```
+--------------------------------------------------------------+
| llastraea -- trust court for /tmp/demo-project               |
|--------------------------------------------------------------|
| VERDICT: TRUSTED                                             |
| JUSTICE SCALE: [####################] 100/100                |
+--------------------------------------------------------------+

[Secrets]  Trusted
  Files scanned; binary files and files over 1 MiB skipped. Unknown formats are flagged by entropy in secret assignments.
  No findings.

[Dependencies]  Trusted
  1 direct dependencies parsed. Outdated checks are not run (pass --check-latest).
  No findings.

[Provenance]  Dismissed
  Not a git repository; provenance signals unavailable.
  No findings.

[Licence & Hygiene]  Trusted
  Licence: MIT. CI configured: yes.
  No findings.
```

When output is piped, colours are disabled automatically. Use
`--no-color` to force plain output on a terminal.

## The four trials

| Trial | What it checks | Skipped when |
| --- | --- | --- |
| Secrets | Files and git history for leaked tokens and keys, with file and line evidence. Known formats match by pattern; unknown formats are flagged by Shannon entropy inside secret-looking assignments. Values are masked in all output. | Never, for a local directory |
| Dependencies | `requirements.txt`, `pyproject.toml`, and `package.json`. Flags unpinned dependencies and names close to popular packages. With `--check-latest`, also flags pinned dependencies a major (medium) or minor (low) release behind the latest PyPI/npm version. | No manifest is found |
| Provenance | Git history: last commit age, contributor count, and signed-commit ratio in a sample of up to 100 commits. | Not a git repository |
| Licence & Hygiene | Licence detection from the licence file text, plus README and CI presence. | Never, for a local directory |

A trial with no data is marked **Dismissed**. That means "not judged",
not "passed". A Dismissed trial does not raise the score.

## Verdicts and scoring

Per-trial verdicts:

| Verdict | Meaning |
| --- | --- |
| Trusted | No findings, or only low-severity findings |
| Caution | At least one medium-severity finding |
| Guilty | At least one high- or critical-severity finding |
| Dismissed | No data to judge |

The overall score starts at 100 and subtracts points per finding:
critical 25, high 15, medium 8, low 3. The score is floored at 0.

The overall verdict is **Guilty** if any finding is critical or the
score falls below 50, **Caution** if any trial is Guilty or the score
falls below 80, and **Trusted** otherwise.

Every finding carries a remediation step. The text and Markdown reports
end with a deduplicated remediation checklist.

## Output formats

| Format | Use |
| --- | --- |
| `text` (default) | Human-readable verdict cards and the justice-scale gauge |
| `json` | Structured data: score, overall verdict, trials, findings, remediation |
| `markdown` | A report with a trial table and a remediation checklist |

## Limitations

- Secret detection combines known-format patterns with an entropy
  heuristic: a long, high-entropy value assigned to a secret-looking
  name (`client_secret`, `signingKey`, `WEBHOOK_SECRET`) or sent as a
  Bearer token is flagged at medium severity even when its format is
  unknown. It will still miss
  low-entropy secrets (passphrases, short PINs), secrets assigned to
  innocuous names, and anything split or encoded beyond recognition.
  A Trusted secrets verdict is not proof that no secret is present.
- Typosquat detection compares names against a small list of popular
  packages. A flagged name is a signal to check, not proof of malice.
- Outdated-package checks run only with `--check-latest`. They compare
  the version a manifest names — an exact pin, a compatible-release
  clause (`~=`), or an npm caret/tilde/exact range — against the latest
  registry release, and flag major/minor lag only; patch lag is not
  reported. Minor lag is only flagged when the spec is actually bound
  at the minor (`==2.31.0`, `~=2.31.0`, `~1.2.3`, `^0.2.3`): `~=2.31`
  and `^17.0.2` already install the newest minor in their major.
  Open ranges (`>=2.0`, `*`) are skipped because they install
  newer releases anyway, so the check says nothing about what a
  lockfile actually resolved. A dependency that cannot be checked
  (offline, private package, registry error) is counted in the trial
  note, never flagged. At most 100 registry queries are made per run.
- Provenance signals describe activity, not quality. A quiet project
  can be sound, and a busy one can be unsafe.
- For a PyPI package name, only metadata is available. The secrets
  and provenance trials are Dismissed in that mode; pass a local
  checkout for a full judgement.

## Security notes

- Secret values are never printed in full, in any output format.
  Evidence shows a pattern name, a file and line, and a masked value
  (first two and last two characters only).
- Binary files and files over 1 MiB are skipped during the secrets
  scan, as are `.git`, `__pycache__`, `node_modules`, and virtual
  environments. Git history scanning is capped at 5 MiB of diff output.
- `--check-latest` sends only dependency names, only to `pypi.org` and
  `registry.npmjs.org` over HTTPS; redirects elsewhere are refused,
  responses are size-capped, and a registry version string is validated
  before it can appear in output.
- Known vendor documentation examples, such as
  `AKIAIOSFODNN7EXAMPLE`, are not flagged.

## License

MIT. See [LICENSE](LICENSE).
