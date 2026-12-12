"""Secrets trial: scan files and git history for leaked credentials.

Rules that keep false positives down:
- Files under .git, __pycache__, node_modules, .venv/venv, dist, and
  build are skipped, as are binary files and files over the size cap.
- A generic ``key = value`` assignment only counts when the variable name
  mentions key/token/secret/password and the value is long enough and is
  not a placeholder (see redact.is_placeholder).
- Specific prefixes (AWS, GitHub, Slack, private keys) count on their own.
- Unknown formats are caught heuristically: a value assigned to a
  secret-looking name (``client_secret``, ``signingKey``, ...) whose
  Shannon entropy is high enough to look machine-generated is flagged
  at medium severity. Hash-shaped values (``sha256:...``, integrity
  strings, UUIDs) and lockfiles are allowlisted, and names that point
  at non-secrets (``password_hash``, ``token_type``, ``public_key``)
  are never treated as secret context.
- Output never contains a full secret value; see redact.redact_value.
"""

from __future__ import annotations

import math
import os
import re
import subprocess
from collections import Counter

from .models import Finding, Trial, trial_verdict
from .redact import is_placeholder, redact_value

MAX_FILE_BYTES = 1_048_576
MAX_HISTORY_BYTES = 5_000_000

SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv",
    "dist", "build", ".tox", ".eggs",
}
SKIP_EXTS = {
    ".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".ico",
    ".pdf", ".zip", ".tar", ".gz", ".woff", ".woff2", ".ttf",
    ".mp3", ".mp4", ".so", ".dll", ".exe",
}

# Well-known documentation examples. These are published by vendors as
# examples and are not real credentials; flagging them is noise.
KNOWN_EXAMPLES = {
    "AKIAIOSFODNN7EXAMPLE",
    "AKIAI44QH8DHBEXAMPLE",
}

# (name, regex, severity)
PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}"), "critical"),
    ("GitHub token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"), "critical"),
    ("GitHub fine-grained token", re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "critical"),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "critical"),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "critical"),
    ("Generic API key", re.compile(r"(?i)(?:api[_-]?key|access[_-]?token|secret[_-]?key)\s*[:=]\s*[\"']?([A-Za-z0-9_\-./]{16,})[\"']?"), "high"),
    ("Password assignment", re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']?"), "high"),
]


# --- Entropy heuristic for unknown credential formats -------------------
#
# Pattern matching only catches formats it already knows. A credential
# from a vendor with no recognisable prefix still tends to look
# machine-generated: long, with high Shannon entropy. Entropy alone
# would flag every hash and lockfile entry, so it only counts inside an
# assignment to a secret-looking name, and hash-shaped values and
# lockfiles are allowlisted. Findings are medium severity: this is a
# suspicion to review, not a known-format match.

ENTROPY_MIN_LENGTH = 20
ENTROPY_MIN_BITS = 4.2          # bits per character, mixed alphabets
ENTROPY_HEX_MIN_BITS = 3.5      # hex caps at 4.0; random hex sits ~3.9
ENTROPY_MIN_DISTINCT = 12

LOCKFILE_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "pipfile.lock", "cargo.lock", "composer.lock", "gemfile.lock",
    "go.sum", "uv.lock", "flake.lock", "bun.lockb",
}

# Name tokens that make an assignment secret context on their own.
_SENSITIVE_TOKENS = {
    "secret", "token", "password", "passwd", "pwd", "credential",
    "credentials", "apikey", "auth", "bearer", "private", "signing",
    "encryption", "session",
}
# "key" alone is too broad (cache_key, sort_key); it counts in pairs.
_SENSITIVE_KEY_PAIRS = {
    "api", "access", "secret", "private", "signing", "encryption",
    "auth", "master", "license", "session",
}
# Name tokens that point at a non-secret even next to a sensitive word:
# password_hash, token_type, public_key, secret_name, session_id, ...
_NON_SECRET_TOKENS = {
    "public", "hash", "checksum", "fingerprint", "digest", "signature",
    "id", "uuid", "url", "uri", "endpoint", "host", "name", "type",
    "algorithm", "algo", "length", "size", "count", "version",
    "question", "hint", "policy", "required", "enabled", "expiry",
    "ttl", "format", "encoding", "prefix", "suffix", "header",
}

# name = "value" | "name": 'value' | NAME=value | name: value
# env["NAME"] = "value" also counts. The lookbehind and the bounded
# name keep matching linear on pathological lines: without them a
# single 20k-character token (a hex blob, a minified bundle) makes the
# engine retry the name at every offset with full backtracking, which
# is quadratic — 11 s at 20k characters, minutes at the 1 MiB cap.
_ASSIGNMENT_RE = re.compile(
    r"""(?<![A-Za-z0-9_])["']?([A-Za-z0-9_][A-Za-z0-9_\-]{0,63})["']?"""
    r"""\s*\]?\s*[:=]\s*"""
    r"""(?:(["'`])((?:(?!\2).){8,}?)\2|([A-Za-z0-9_+\-./=~:]{16,}))"""
)

# Authorization headers carry the credential after the scheme word,
# with no assignment for the entropy check to anchor on.
_BEARER_RE = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9_\-./+=~]{20,})")

_HASH_VALUE_RE = re.compile(
    r"(?i)^(?:sha1|sha224|sha256|sha384|sha512|md5)[:\-][A-Za-z0-9+/=\-]+$"
)
_UUID_RE = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_HEX_RE = re.compile(r"(?i)^[0-9a-f]+$")
_KEYBOARD_ROWS = (
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
)


def shannon_entropy(value: str) -> float:
    """Shannon entropy of *value* in bits per character."""
    if not value:
        return 0.0
    n = len(value)
    return -sum(
        (count / n) * math.log2(count / n)
        for count in Counter(value).values()
    )


def _name_tokens(name: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t]


# Concatenated names have no token boundary to split on:
# CLIENTSECRET, AUTHTOKEN, privatekey, secretkey. A sensitive word
# inside one token counts, fenced against secretary/tokenizer and
# against identifier-shaped endings (clientsecretid, passwordhash).
_CONCAT_SENSITIVE = (
    "secret", "password", "passwd", "apikey", "privatekey",
    "accesstoken", "authtoken", "signingkey", "encryptionkey",
    "sessionkey", "masterkey", "credential",
)
_CONCAT_NON_SECRET = (
    "secretary", "tokenizer", "hash", "public", "fingerprint",
    "checksum", "digest",
)


def _is_secret_name(name: str) -> bool:
    tokens = _name_tokens(name)
    if not tokens or "public" in tokens:
        return False
    # The last token is the head noun: password_hash, token_type,
    # secret_name and session_id point at non-secrets, while a
    # non-secret word earlier does not veto a sensitive head
    # (webhook_signature_secret is a real credential name).
    if tokens[-1] in _NON_SECRET_TOKENS:
        return False
    if any(t in _SENSITIVE_TOKENS for t in tokens):
        return True
    if "key" in tokens and any(t in _SENSITIVE_KEY_PAIRS for t in tokens):
        return True
    for token in tokens:
        if any(marker in token for marker in _CONCAT_NON_SECRET):
            continue
        if token.endswith(("id", "name", "type", "url")):
            continue
        if any(word in token for word in _CONCAT_SENSITIVE):
            return True
    return False


def _is_allowlisted_value(value: str) -> bool:
    """Hash-shaped and reference values that are not credentials."""
    if _HASH_VALUE_RE.match(value) or _UUID_RE.match(value):
        return True
    lowered = value.lower()
    if lowered.startswith(("http://", "https://", "data:", "sha512-")):
        return True
    if value.startswith(("/", "./", "../", "~", "<", "{", "$", "%")):
        return True  # path, template, or environment reference
    if lowered.endswith((".pem", ".key", ".crt", ".cer", ".p12")):
        return True  # a path to a key file, not key material
    return False


def _looks_like_sequence(value: str) -> bool:
    """Keyboard walks and alphabets have high entropy but no secrecy."""
    lowered = value.lower()
    for row in _KEYBOARD_ROWS:
        if lowered in row or lowered in row[::-1]:
            return True
    codes = [ord(c) for c in lowered]
    steps = {b - a for a, b in zip(codes, codes[1:])}
    if len(steps) == 1 and steps.pop() in (1, -1):
        return True
    # Concatenated keyboard rows (qwertyuiop + asdfghjkl + ...) are not
    # a contiguous substring of one row, but almost every adjacent pair
    # is neighbours on a row. Random values sit far below this ratio.
    pairs = list(zip(lowered, lowered[1:]))
    neighbours = sum(
        1 for a, b in pairs
        if any(a in row and b in row
               and abs(row.index(a) - row.index(b)) == 1
               for row in _KEYBOARD_ROWS)
    )
    return bool(pairs) and neighbours / len(pairs) >= 0.6


ENTROPY_MAX_LENGTH = 8192  # longer is a blob, not a credential value
ENTROPY_BASE32_MIN_BITS = 4.0  # base32 caps at 5.0; TOTP secrets sit ~4.1


def looks_like_unknown_secret(value: str) -> bool:
    """True when *value* looks machine-generated rather than chosen."""
    if not ENTROPY_MIN_LENGTH <= len(value) <= ENTROPY_MAX_LENGTH:
        return False
    if any(c.isspace() for c in value) or value.isdigit():
        return False
    if len(set(value)) < ENTROPY_MIN_DISTINCT:
        return False
    if is_placeholder(value) or _is_allowlisted_value(value):
        return False
    if _looks_like_sequence(value):
        return False
    # 0x-prefixed hex (private keys, hashes) is still hex; the prefix
    # must not push it into the mixed-alphabet threshold it cannot meet.
    hex_part = value[2:] if value[:2].lower() == "0x" else value
    if _HEX_RE.match(hex_part):
        return (len(hex_part) >= 32
                and shannon_entropy(hex_part) >= ENTROPY_HEX_MIN_BITS)
    entropy = shannon_entropy(value)
    if re.fullmatch(r"[A-Z2-7]+", value):
        # Base32 (TOTP secrets): a 32-char sample rarely reaches the
        # mixed-alphabet threshold even when uniformly random.
        return len(value) >= 32 and entropy >= ENTROPY_BASE32_MIN_BITS
    return entropy >= ENTROPY_MIN_BITS


def _entropy_findings(
    text: str, evidence_prefix: str, filename: str,
    already_flagged: list[str],
) -> list[Finding]:
    if os.path.basename(filename).lower() in LOCKFILE_NAMES:
        return []
    findings: list[Finding] = []
    for match in _ASSIGNMENT_RE.finditer(text):
        name = match.group(1)
        value = match.group(3) if match.group(3) is not None else match.group(4)
        if not value or not _is_secret_name(name):
            continue
        # Unquoted values that are plain identifiers are code, not data.
        if match.group(3) is None and not any(c.isdigit() for c in value):
            continue
        if value in KNOWN_EXAMPLES:
            continue
        # A known-format pattern already reported this value on this line.
        if any(value in flagged or flagged in value
               for flagged in already_flagged):
            continue
        if not looks_like_unknown_secret(value):
            continue
        findings.append(Finding(
            "medium",
            "Possible high-entropy secret in assignment",
            f"{evidence_prefix}: {name} {redact_value(value)} "
            f"(entropy {shannon_entropy(value):.2f} bits/char)",
            "If this is a real credential, rotate it and move it out "
            "of the project; if it is a hash or test value, rename the "
            "variable so it does not look like a secret.",
        ))
    for match in _BEARER_RE.finditer(text):
        value = match.group(1)
        if value in KNOWN_EXAMPLES:
            continue
        if any(value in flagged or flagged in value
               for flagged in already_flagged):
            continue
        if not looks_like_unknown_secret(value):
            continue
        findings.append(Finding(
            "medium",
            "Possible high-entropy bearer token",
            f"{evidence_prefix}: Bearer {redact_value(value)} "
            f"(entropy {shannon_entropy(value):.2f} bits/char)",
            "If this is a real credential, rotate it and move it out "
            "of the project; send it from a secret manager instead of "
            "writing it into a header in source.",
        ))
    return findings


def _is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return True


def _iter_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if os.path.splitext(name)[1].lower() in SKIP_EXTS:
                continue
            yield os.path.join(dirpath, name)


def _scan_text(
    text: str, evidence_prefix: str, filename: str = ""
) -> list[Finding]:
    findings: list[Finding] = []
    flagged_values: list[str] = []
    for name, pattern, severity in PATTERNS:
        for match in pattern.finditer(text):
            if name == "Private key":
                findings.append(Finding(
                    severity, "Private key material in file",
                    f"{evidence_prefix}: {name}",
                    "Remove the key from the project, rotate it, and use a secret manager.",
                ))
                continue
            # For generic patterns the secret is capture group 1 when present.
            secret = match.group(1) if match.lastindex else match.group(0)
            if secret in KNOWN_EXAMPLES:
                continue
            if name in ("Generic API key", "Password assignment"):
                if is_placeholder(secret):
                    continue
            flagged_values.append(secret)
            masked = redact_value(secret)
            findings.append(Finding(
                severity, f"Possible leaked {name.lower()}",
                f"{evidence_prefix}: {name} {masked}",
                "Rotate this credential and move it out of the project.",
            ))
    findings.extend(
        _entropy_findings(text, evidence_prefix, filename, flagged_values)
    )
    return findings


def _scan_file(path: str, root: str) -> list[Finding]:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return []
        if _is_binary(path):
            return []
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
    except OSError:
        return []
    rel = os.path.relpath(path, root)
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for finding in _scan_text(line, f"{rel}:{lineno}", rel):
            out.append(finding)
    return out


def _scan_history(root: str) -> list[Finding]:
    """Scan git history diffs, capped, with the same patterns and masking."""
    git_dir = os.path.join(root, ".git")
    if not os.path.isdir(git_dir):
        return []
    try:
        proc = subprocess.run(
            ["git", "-C", root, "log", "--all", "-p", "--no-color",
             "--no-ext-diff"],
            capture_output=True, timeout=15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = proc.stdout.decode("utf-8", "ignore")[:MAX_HISTORY_BYTES]
    findings: list[Finding] = []
    current_commit = "unknown"
    current_file = ""
    for line in text.splitlines():
        if line.startswith("commit "):
            current_commit = line.split()[1][:12]
        elif line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            for finding in _scan_text(
                line[1:], f"git history {current_commit}", current_file
            ):
                findings.append(finding)
    return findings


def run_secrets_trial(root: str, include_history: bool = True) -> Trial:
    findings: list[Finding] = []
    for path in _iter_files(root):
        findings.extend(_scan_file(path, root))
    if include_history:
        findings.extend(_scan_history(root))
    # De-duplicate identical (severity, message, evidence) findings.
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.severity, finding.message, finding.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return Trial(
        name="Secrets",
        verdict=trial_verdict(unique),
        findings=unique,
        note="Files scanned; binary files and files over 1 MiB skipped. "
        "Unknown formats are flagged by entropy in secret assignments.",
    )
