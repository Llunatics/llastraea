"""Dependencies trial: parse manifests, flag unpinned and lookalike names.

No network calls are made by default. With ``--check-latest`` the trial
additionally asks PyPI (Python dependencies) and the npm registry
(JavaScript dependencies) for the latest published version of each
dependency whose manifest names a concrete version (an exact pin, a
compatible-release clause, or an npm caret/tilde/exact range), and flags
the ones a major or minor release behind. Only dependency names are
sent, and only to those two registries. Unpinned dependencies are a
supply-chain risk on their own, and a name one edit away from a popular
package is a typosquat signal worth flagging.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import Finding, Trial, trial_verdict

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore

# A deliberately small, well-known list. It is a signal, not a blocklist:
# a name close to one of these is flagged for review, never declared
# malicious on spelling alone.
POPULAR = {
    # Python
    "requests", "numpy", "pandas", "django", "flask", "fastapi",
    "pytest", "pydantic", "sqlalchemy", "boto3", "click", "rich",
    "cryptography", "pillow", "beautifulsoup4", "lxml", "celery",
    "redis", "uvicorn", "gunicorn", "tornado", "scipy", "matplotlib",
    "tensorflow", "torch", "transformers", "openai", "httpx", "aiohttp",
    "pytest-asyncio", "setuptools", "wheel", "python-dotenv",
    # JavaScript
    "react", "vue", "angular", "express", "lodash", "axios", "next",
    "typescript", "webpack", "vite", "eslint", "prettier", "jest",
    "chalk", "commander", "moment", "jquery", "three", "socket.io",
}


def edit_distance(a: str, b: str) -> int:
    """Levenshtein distance, capped early at 3 for speed."""
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def parse_requirement(line: str) -> tuple[str, str] | None:
    """Parse one requirement line into (name, spec) or None.

    Extras (``requests[security]``) are stripped from the spec: a bare
    name with only extras and no version is unpinned, exactly like a
    bare name. Environment markers (after ``;``) are stripped too.
    """
    line = line.strip()
    if not line or line.startswith(("#", "-", "git+", "http")):
        return None
    match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\s*\[[^\]]*\])?\s*(.*)$", line)
    if not match:
        return None
    name = match.group(1)
    spec = match.group(2).strip()
    # Strip environment markers and trailing comments.
    spec = spec.split(";")[0].strip()
    # Legacy parenthesised form from PyPI requires_dist:
    # ``requests (==2.31.0)`` names the same pin as ``requests==2.31.0``.
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1].strip()
    return name, spec


def _parse_requirements_file(path: str) -> list[tuple[str, str]]:
    deps: list[tuple[str, str]] = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parsed = parse_requirement(line.split("#")[0])
                if parsed:
                    deps.append(parsed)
    except OSError:
        pass
    return deps


def _parse_pyproject(path: str) -> list[tuple[str, str]]:
    deps: list[tuple[str, str]] = []
    try:
        if tomllib is not None:
            with open(path, "rb") as fh:
                data = tomllib.load(fh)
            project = data.get("project", {})
            for req in project.get("dependencies", []) or []:
                parsed = parse_requirement(str(req))
                if parsed:
                    deps.append(parsed)
            for group in (project.get("optional-dependencies", {}) or {}).values():
                for req in group or []:
                    parsed = parse_requirement(str(req))
                    if parsed:
                        deps.append(parsed)
            return deps
    except Exception:
        # Malformed TOML with a real parser available: report no deps
        # rather than hallucinating them from stray quoted strings.
        if tomllib is not None:
            return []
    # Fallback (Python 3.10, no tomllib): parse only strings inside an
    # explicit ``dependencies = [...]`` list, never the whole file.
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
        for block in re.findall(r"dependencies\s*=\s*\[(.*?)\]", text, re.DOTALL):
            for req in re.findall(r'"([^"]*)"', block):
                parsed = parse_requirement(req)
                if parsed:
                    deps.append(parsed)
    except OSError:
        pass
    return deps


def _parse_package_json(path: str) -> list[tuple[str, str]]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    deps: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            deps.append((str(name), str(spec)))
    return deps


def collect_dependencies(root: str) -> list[tuple[str, str, str]]:
    """Return (name, spec, source-file) for every manifest found."""
    out: list[tuple[str, str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in (".git", "node_modules", ".venv", "venv",
                                    "dist", "build", ".tox", ".eggs")]
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if name == "package.json":
                parsed = _parse_package_json(path)
            elif name == "pyproject.toml":
                parsed = _parse_pyproject(path)
            elif name.startswith("requirements") and name.endswith(".txt"):
                parsed = _parse_requirements_file(path)
            else:
                continue
            for dep_name, spec in parsed:
                out.append((dep_name, spec, rel))
    # De-duplicate by (ecosystem, name). The same name in a Python
    # manifest and in package.json is two different packages, so both
    # survive. Within one ecosystem, a spec that names a concrete
    # version wins over an open range: walk order must not let a
    # ``requests>=2.0`` in one manifest hide a ``requests==2.31.0``
    # pin in another from the outdated check.
    seen: dict[tuple[str, str], tuple[str, str, str]] = {}
    for dep in out:
        key = (ecosystem_of(dep[2]), dep[0].lower())
        existing = seen.get(key)
        if existing is None or (
                declared_version(existing[1], key[0]) is None
                and declared_version(dep[1], key[0]) is not None):
            seen[key] = dep
    return list(seen.values())


def ecosystem_of(source: str) -> str:
    """Which registry a manifest's dependencies belong to."""
    return "npm" if os.path.basename(source) == "package.json" else "pypi"


# ---------------------------------------------------------------------------
# --check-latest: compare the version a manifest names against the
# registry's latest release.
# ---------------------------------------------------------------------------

#: Hard cap on registry queries per run, so a huge manifest cannot turn
#: the trial into an unbounded network crawl.
MAX_LATEST_CHECKS = 100

_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+)*(?:[-.+][0-9A-Za-z.-]+)?$")


def parse_version(text: str) -> tuple[int, ...] | None:
    """Numeric release tuple of a version string, or None.

    Handles a leading ``v``, a PEP 440 epoch (``1!2.0``), and drops
    pre/post/dev/local suffixes: ``2.31.0rc1`` and ``1.0.0-beta.1``
    both parse by their release numbers. The comparison is deliberately
    coarse — it only has to tell major/minor lag apart.
    """
    text = text.strip().lower()
    if "!" in text:
        text = text.split("!", 1)[1]
    match = re.match(r"^v?(\d+(?:\.\d+)*)", text)
    if not match:
        return None
    parts = match.group(1).split(".")
    # A manifest is untrusted input: a component with thousands of
    # digits would raise ValueError from int() (the 4300-digit limit)
    # and abort the whole scan. No real release component is longer
    # than ten digits.
    if any(len(part) > 10 for part in parts):
        return None
    return tuple(int(part) for part in parts)


def declared_version(spec: str, ecosystem: str) -> tuple[tuple[int, ...], bool] | None:
    """The concrete version a spec names, as (release tuple, minor_bound).

    Only bounded specs qualify: Python ``==``/``===``/``~=`` and npm
    exact/caret/tilde/x-ranges. An open floor (``>=2.0``) installs the
    latest release anyway, so calling it outdated would be wrong; a
    URL, git, file, or workspace spec has no registry version at all.

    ``minor_bound`` says whether the spec actually prevents installing
    a newer minor release. ``~=2.31`` (``==2.*``) and ``^17.0.2``
    (``<18.0.0``) install the latest minor in their major, so minor
    lag against them is not outdatedness; ``~=2.31.0`` (``==2.31.*``),
    ``~1.2.3`` (``<1.3.0``), and ``^0.2.3`` (``<0.3.0``) are bound at
    the minor. Every bounded spec here prevents the next major.
    """
    spec = spec.strip()
    if not spec:
        return None
    if ecosystem == "pypi":
        if "," in spec:
            return None  # a compound range, not a pin
        match = re.match(r"^(===|==|~=)\s*(\S+)$", spec)
        if not match:
            return None
        operator, version = match.group(1), match.group(2)
        wildcard = version.endswith(".*")
        if wildcard:
            version = version[:-2]
        parsed = parse_version(version)
        if not parsed:
            return None
        if operator == "~=":
            # ~=V.N allows ==V.*; ~=V.N.P allows only ==V.N.*.
            minor_bound = len(parsed) >= 3
        else:
            # ==V.* floats across minors; ==V.N.* and exact pins do not.
            minor_bound = not wildcard or len(parsed) >= 2
        return parsed, minor_bound
    # npm
    if any(token in spec for token in ("||", " ", ":", "/", "latest", "*")) \
            and not re.fullmatch(r"[\^~=]?v?\d+(?:\.(?:\d+|x|X|\*)){0,2}", spec):
        return None
    match = re.fullmatch(
        r"([\^~=]?)(v?\d+(?:\.(?:\d+|x|X|\*)){0,2})"
        r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", spec)
    if not match:
        return None
    operator = match.group(1)
    parts = match.group(2).lstrip("v").split(".")
    numeric: list[int] = []
    for part in parts:
        if part.lower() in ("x", "*"):
            break
        if len(part) > 10:  # see parse_version: untrusted manifest
            return None
        numeric.append(int(part))
    if not numeric:
        return None
    if operator == "^":
        # ^V[.N[.P]] floats across minors for V >= 1; ^0.N.P is bound
        # at the minor (<0.(N+1).0); bare ^0 floats, ^0.0 is bound.
        minor_bound = numeric[0] == 0 and len(numeric) >= 2
    elif operator == "~":
        # ~V floats across minors (<(V+1).0.0); ~V.N[.P] is bound.
        minor_bound = len(numeric) >= 2
    else:
        # Exact (=V.N.P, V.N.P) and x-ranges: V / V.x float across
        # minors, V.N.x is bound at the minor.
        minor_bound = len(numeric) >= 2
    return tuple(numeric), minor_bound


def version_lag(declared: tuple[int, ...], minor_bound: bool,
                latest: tuple[int, ...]) -> str | None:
    """``"major"``, ``"minor"``, or None if not a major/minor behind.

    Patch-level lag is not flagged. Minor lag only counts when the
    spec is bound at the minor (see :func:`declared_version`): a caret
    or ``~=V.N`` range already installs the newest minor, so flagging
    it would be a false positive.
    """
    if latest[0] > declared[0]:
        return "major"
    if latest[0] < declared[0] or not minor_bound:
        return None
    declared_minor = declared[1] if len(declared) > 1 else 0
    latest_minor = latest[1] if len(latest) > 1 else 0
    if latest_minor > declared_minor:
        return "minor"
    return None


class _RegistryRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects away from the two registries over HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https" or parsed.hostname not in (
                "pypi.org", "registry.npmjs.org"):
            raise urllib.error.URLError(
                f"refusing redirect to {parsed.hostname!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_capped(response, cap: int, deadline: float) -> bytes | None:
    """Read at most ``cap`` bytes within ``deadline`` seconds total.

    The socket timeout alone is per-recv: a slow-drip body (a byte
    every few seconds) would hold the query open indefinitely. Chunked
    reads against a monotonic deadline bound the whole body; exceeding
    either the size cap or the deadline returns None.
    """
    chunks: list[bytes] = []
    total = 0
    end = time.monotonic() + deadline
    while True:
        chunk = response.read(min(65536, cap + 1 - total))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > cap or time.monotonic() > end:
            return None


def fetch_latest_version(ecosystem: str, name: str,
                         timeout: float = 5.0) -> str | None:
    """Latest published version from PyPI/npm, or None on any failure.

    Failure is never an error for the trial: offline, a private
    package, or a registry hiccup just means "could not check".
    """
    if ecosystem == "pypi":
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
            return None
        url = "https://pypi.org/pypi/{}/json".format(
            urllib.parse.quote(name, safe=""))
        cap = 16 * 1024 * 1024  # PyPI JSON carries every release file
    else:
        if not re.fullmatch(r"(@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+", name):
            return None
        url = "https://registry.npmjs.org/{}/latest".format(
            urllib.parse.quote(name, safe=""))
        cap = 8 * 1024 * 1024  # the version document can embed a README
    request = urllib.request.Request(url, headers={
        "User-Agent": "llastraea (+https://github.com/Llunatics/llastraea)",
        "Accept": "application/json",
    })
    try:
        opener = urllib.request.build_opener(_RegistryRedirectHandler())
        with opener.open(request, timeout=timeout) as response:
            body = _read_capped(response, cap, deadline=timeout * 6)
        if body is None:
            return None
        data = json.loads(body)
        if ecosystem == "pypi":
            version = (data.get("info") or {}).get("version")
        else:
            version = data.get("version")
    except Exception:
        return None
    if not isinstance(version, str) or len(version) > 64 \
            or not _VERSION_RE.match(version.strip()):
        return None
    return version.strip()


def outdated_findings(
        deps: list[tuple[str, str, str]],
        fetcher=None) -> tuple[list[Finding], str]:
    """Major/minor-behind findings for pinned deps, plus a summary note.

    ``deps`` is (name, spec, source) as from :func:`collect_dependencies`;
    the ecosystem comes from the source manifest. ``fetcher`` maps
    (ecosystem, name) to a latest-version string or None and is
    injectable so tests never touch the network.
    """
    if fetcher is None:
        fetcher = fetch_latest_version
    candidates = []
    for name, spec, source in deps:
        ecosystem = ecosystem_of(source)
        declared = declared_version(spec, ecosystem)
        if declared is not None:
            candidates.append((name, spec, source, ecosystem, declared))
    if not candidates:
        return [], "Latest check: no pinned dependencies to check."
    attempted = candidates[:MAX_LATEST_CHECKS]

    def fetch(candidate):
        try:
            return fetcher(candidate[3], candidate[0])
        except Exception:
            return None

    if len(attempted) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            latests = list(pool.map(fetch, attempted))
    else:
        latests = [fetch(attempted[0])]

    findings: list[Finding] = []
    checked = 0
    for (name, spec, source, ecosystem, (declared, minor_bound)), latest in \
            zip(attempted, latests):
        if not latest or len(latest) > 64 or not _VERSION_RE.match(latest):
            continue  # registry output is untrusted; never echo it raw
        latest_tuple = parse_version(latest)
        if latest_tuple is None:
            continue
        checked += 1
        lag = version_lag(declared, minor_bound, latest_tuple)
        if lag is None:
            continue
        registry = "PyPI" if ecosystem == "pypi" else "npm"
        declared_text = ".".join(str(part) for part in declared)
        findings.append(Finding(
            "medium" if lag == "major" else "low",
            f"Outdated dependency: {name} {declared_text} is a {lag} "
            f"version behind latest {latest}",
            f"{source}: {name} {spec} (latest {latest} on {registry})",
            f"Review the {latest} release notes and update {name} "
            f"in {source}.",
        ))
    unchecked = len(candidates) - checked
    note = (f"Latest check: {checked} of {len(candidates)} pinned "
            f"dependencies checked against PyPI/npm; {len(findings)} a "
            f"major/minor version behind")
    note += f"; {unchecked} could not be checked." if unchecked else "."
    return findings, note


def _manifest_found(root: str) -> bool:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in (".git", "node_modules", ".venv", "venv",
                                    "dist", "build", ".tox", ".eggs")]
        for name in filenames:
            if name == "package.json" or name == "pyproject.toml" or (
                    name.startswith("requirements") and name.endswith(".txt")):
                return True
    return False


def run_deps_trial(root: str, check_latest: bool = False,
                   latest_fetcher=None) -> Trial:
    deps = collect_dependencies(root)
    if not deps:
        if _manifest_found(root):
            return Trial(name="Dependencies", verdict="Trusted", findings=[],
                         note="Manifest found with no direct dependencies.")
        return Trial(name="Dependencies", verdict="Dismissed",
                     findings=[],
                     note="No requirements.txt, pyproject.toml, or package.json found.")
    findings: list[Finding] = []
    for name, spec, source in deps:
        lowered = name.lower()
        if not spec or spec in ("*", "latest"):
            findings.append(Finding(
                "medium", f"Unpinned dependency: {name}",
                f"{source}: {name}",
                f"Pin {name} to an exact version in {source}.",
            ))
        if lowered not in POPULAR:
            for popular in POPULAR:
                if edit_distance(lowered, popular) in (1, 2):
                    findings.append(Finding(
                        "high",
                        f"Possible typosquat: {name} looks like {popular}",
                        f"{source}: {name}",
                        f"Verify {name} is the intended package before using it.",
                    ))
                    break
    if check_latest:
        outdated, latest_note = outdated_findings(deps, latest_fetcher)
        findings.extend(outdated)
        note = f"{len(deps)} direct dependencies parsed. {latest_note}"
    else:
        note = (f"{len(deps)} direct dependencies parsed. Outdated checks "
                f"are not run (pass --check-latest).")
    return Trial(name="Dependencies", verdict=trial_verdict(findings),
                 findings=findings, note=note)
