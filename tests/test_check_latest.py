import json
import os
import tempfile
import unittest
from unittest import mock

from llastraea import cli
from llastraea.deps import (
    declared_version,
    fetch_latest_version,
    outdated_findings,
    parse_version,
    run_deps_trial,
    version_lag,
)


def fake_fetcher(latest):
    """Fetcher stub: latest maps (ecosystem, name) to a version or None."""
    calls = []

    def fetch(ecosystem, name):
        calls.append((ecosystem, name))
        return latest.get((ecosystem, name))

    fetch.calls = calls
    return fetch


class TestVersionParsing(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(parse_version("2.31.0"), (2, 31, 0))
        self.assertEqual(parse_version("v1.2"), (1, 2))
        self.assertEqual(parse_version("1!2.0"), (2, 0))
        self.assertEqual(parse_version("2.31.0rc1"), (2, 31, 0))
        self.assertEqual(parse_version("1.0.0-beta.1"), (1, 0, 0))
        self.assertIsNone(parse_version("latest"))
        self.assertIsNone(parse_version(""))

    def test_declared_version_python(self):
        self.assertEqual(declared_version("==2.31.0", "pypi"), ((2, 31, 0), True))
        self.assertEqual(declared_version("~=2.31", "pypi"), ((2, 31), False))
        self.assertEqual(declared_version("==2.*", "pypi"), ((2,), False))
        self.assertEqual(declared_version("==2.31.*", "pypi"), ((2, 31), True))
        self.assertEqual(declared_version("~=2.31.0", "pypi"), ((2, 31, 0), True))
        # Open floors and compound ranges install newer releases anyway.
        self.assertIsNone(declared_version(">=2.0", "pypi"))
        self.assertIsNone(declared_version(">=2.0,<3.0", "pypi"))
        self.assertIsNone(declared_version("", "pypi"))
        self.assertIsNone(declared_version("@ https://example.com/x.whl", "pypi"))

    def test_declared_version_npm(self):
        self.assertEqual(declared_version("^1.2.3", "npm"), ((1, 2, 3), False))
        self.assertEqual(declared_version("^0.2.3", "npm"), ((0, 2, 3), True))
        self.assertEqual(declared_version("~1.2.3", "npm"), ((1, 2, 3), True))
        self.assertEqual(declared_version("~1", "npm"), ((1,), False))
        self.assertEqual(declared_version("1.2.3", "npm"), ((1, 2, 3), True))
        self.assertEqual(declared_version("=1.2.3", "npm"), ((1, 2, 3), True))
        self.assertEqual(declared_version("1.2.x", "npm"), ((1, 2), True))
        self.assertEqual(declared_version("1.x", "npm"), ((1,), False))
        self.assertEqual(declared_version("1", "npm"), ((1,), False))
        for spec in ("*", "latest", ">=1.2.3", "^1.2.3 || ^2.0.0",
                     "file:../local", "git+https://example.com/x.git",
                     "workspace:*", "npm:other@1.0.0"):
            self.assertIsNone(declared_version(spec, "npm"), spec)

    def test_version_lag(self):
        # minor_bound=True: exact pin, ~1.2.3, ~=2.31.0, ^0.2.3.
        self.assertEqual(version_lag((1, 2, 3), True, (2, 0, 0)), "major")
        self.assertEqual(version_lag((1, 2, 3), True, (1, 3, 0)), "minor")
        self.assertIsNone(version_lag((1, 2, 3), True, (1, 2, 9)))  # patch
        self.assertIsNone(version_lag((1, 2, 3), True, (1, 2, 3)))
        self.assertIsNone(version_lag((2, 0, 0), True, (1, 9, 9)))  # ahead
        # minor_bound=False: ^1.2.3, ~=2.31, ==2.* already install the
        # newest minor, so only major lag counts.
        self.assertEqual(version_lag((1, 2, 3), False, (2, 0, 0)), "major")
        self.assertIsNone(version_lag((1, 2, 3), False, (1, 9, 0)))
        self.assertIsNone(version_lag((2,), False, (2, 9, 0)))


class TestOutdatedFindings(unittest.TestCase):
    def test_major_and_minor_flagged_patch_not(self):
        deps = [
            ("requests", "==2.31.0", "requirements.txt"),
            ("flask", "==3.0.0", "requirements.txt"),
            ("click", "==8.1.7", "requirements.txt"),
            ("react", "^17.0.2", "package.json"),
        ]
        fetcher = fake_fetcher({
            ("pypi", "requests"): "3.0.0",
            ("pypi", "flask"): "3.1.0",
            ("pypi", "click"): "8.1.8",
            ("npm", "react"): "19.0.0",
        })
        findings, note = outdated_findings(deps, fetcher)
        by_name = {f.message.split(": ")[1].split(" ")[0]: f for f in findings}
        self.assertEqual(set(by_name), {"requests", "flask", "react"})
        self.assertEqual(by_name["requests"].severity, "medium")
        self.assertEqual(by_name["flask"].severity, "low")
        self.assertIn("latest 19.0.0 on npm", by_name["react"].evidence)
        self.assertIn("4 of 4 pinned dependencies checked", note)
        self.assertIn("3 a major/minor version behind", note)

    def test_unpinned_and_open_specs_never_fetched(self):
        deps = [
            ("requests", ">=2.0", "requirements.txt"),
            ("flask", "", "requirements.txt"),
            ("react", "*", "package.json"),
        ]
        fetcher = fake_fetcher({})
        findings, note = outdated_findings(deps, fetcher)
        self.assertEqual(findings, [])
        self.assertEqual(fetcher.calls, [])
        self.assertIn("no pinned dependencies", note)

    def test_fetch_failure_is_unchecked_not_a_finding(self):
        deps = [("requests", "==2.31.0", "requirements.txt"),
                ("flask", "==3.0.0", "requirements.txt")]

        def fetch(ecosystem, name):
            if name == "requests":
                raise OSError("offline")
            return None

        findings, note = outdated_findings(deps, fetch)
        self.assertEqual(findings, [])
        self.assertIn("0 of 2 pinned dependencies checked", note)
        self.assertIn("2 could not be checked", note)

    def test_garbage_latest_version_is_unchecked(self):
        deps = [("requests", "==2.31.0", "requirements.txt")]
        findings, note = outdated_findings(
            deps, fake_fetcher({("pypi", "requests"): "not-a-version"}))
        self.assertEqual(findings, [])
        self.assertIn("1 could not be checked", note)

    def test_registry_version_with_control_bytes_never_echoed(self):
        deps = [("requests", "==2.31.0", "requirements.txt")]
        findings, note = outdated_findings(
            deps, fake_fetcher({("pypi", "requests"): "3.0.0\x1b[31m"}))
        self.assertEqual(findings, [])
        self.assertIn("1 could not be checked", note)

    def test_registry_queries_are_capped(self):
        deps = [(f"pkg{i}", "==1.0.0", "requirements.txt")
                for i in range(150)]
        fetcher = fake_fetcher(
            {("pypi", f"pkg{i}"): "1.0.0" for i in range(150)})
        findings, note = outdated_findings(deps, fetcher)
        self.assertEqual(len(fetcher.calls), 100)
        self.assertIn("100 of 150 pinned dependencies checked", note)
        self.assertIn("50 could not be checked", note)

    def test_same_name_both_ecosystems_checked_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "requirements.txt"), "w") as fh:
                fh.write("redis==4.0.0\n")
            with open(os.path.join(tmp, "package.json"), "w") as fh:
                json.dump({"dependencies": {"redis": "^3.0.0"}}, fh)
            fetcher = fake_fetcher({
                ("pypi", "redis"): "5.0.0",
                ("npm", "redis"): "4.0.0",
            })
            trial = run_deps_trial(tmp, check_latest=True,
                                   latest_fetcher=fetcher)
            outdated = [f for f in trial.findings
                        if f.message.startswith("Outdated")]
            self.assertEqual(len(outdated), 2)
            self.assertEqual(sorted(fetcher.calls),
                             [("npm", "redis"), ("pypi", "redis")])

    def test_default_trial_stays_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "requirements.txt"), "w") as fh:
                fh.write("requests==2.31.0\n")
            fetcher = fake_fetcher({("pypi", "requests"): "3.0.0"})
            trial = run_deps_trial(tmp, latest_fetcher=fetcher)
            self.assertEqual(fetcher.calls, [])
            self.assertIn("--check-latest", trial.note)
            self.assertFalse(any(f.message.startswith("Outdated")
                                 for f in trial.findings))


class TestFetchLatestVersion(unittest.TestCase):
    def test_invalid_names_never_fetched(self):
        self.assertIsNone(fetch_latest_version("pypi", "../etc/passwd"))
        self.assertIsNone(fetch_latest_version("npm", "a/b/c"))
        self.assertIsNone(fetch_latest_version("npm", "name with spaces"))

    def test_redirect_off_registry_refused(self):
        import urllib.error
        import urllib.request

        from llastraea.deps import _RegistryRedirectHandler

        handler = _RegistryRedirectHandler()
        request = urllib.request.Request("https://pypi.org/pypi/x/json")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(
                request, None, 302, "Found", {},
                "https://evil.example.com/pypi/x/json")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(
                request, None, 302, "Found", {},
                "http://pypi.org/pypi/x/json")


class TestCliWiring(unittest.TestCase):
    def test_check_latest_flag_reaches_judge(self):
        verdict = mock.Mock(overall="Trusted")
        verdict.to_dict.return_value = {}
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(cli, "judge_directory",
                                   return_value=verdict) as judge:
                rc = cli.main([tmp, "--check-latest", "--format", "json"])
            self.assertEqual(rc, 0)
            judge.assert_called_once_with(tmp, check_latest=True)
            with mock.patch.object(cli, "judge_directory",
                                   return_value=verdict) as judge:
                cli.main([tmp, "--format", "json"])
            judge.assert_called_once_with(tmp, check_latest=False)


class TestSaturdayAuditRegressions(unittest.TestCase):
    """Round 7 (2026-12-19): range semantics and hostile manifests."""

    def test_ranges_that_float_across_minors_not_flagged_minor(self):
        # ~=2.31 is ==2.* and ^17.0.2 is <18.0.0: both already install
        # the newest minor, so a newer minor is not outdatedness.
        deps = [
            ("requests", "~=2.31", "requirements.txt"),
            ("react", "^17.0.2", "package.json"),
            ("flask", "~=3.0.0", "requirements.txt"),   # ==3.0.*: bound
            ("vue", "~3.4.0", "package.json"),          # <3.5.0: bound
            ("lodash", "^0.2.3", "package.json"),       # <0.3.0: bound
        ]
        fetcher = fake_fetcher({
            ("pypi", "requests"): "2.34.2",
            ("npm", "react"): "17.5.0",
            ("pypi", "flask"): "3.1.0",
            ("npm", "vue"): "3.5.0",
            ("npm", "lodash"): "0.3.0",
        })
        findings, _ = outdated_findings(deps, fetcher)
        flagged = {f.message.split(": ")[1].split(" ")[0] for f in findings}
        self.assertEqual(flagged, {"flask", "vue", "lodash"})

    def test_huge_version_component_does_not_crash(self):
        huge = "9" * 5000
        self.assertIsNone(parse_version(huge + ".0"))
        self.assertIsNone(declared_version(f"=={huge}.0", "pypi"))
        self.assertIsNone(declared_version(f"^{huge}.0.0", "npm"))
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "requirements.txt"), "w") as fh:
                fh.write(f"requests=={huge}.0\nflask==3.0.0\n")
            fetcher = fake_fetcher({("pypi", "flask"): "4.0.0"})
            trial = run_deps_trial(tmp, check_latest=True,
                                   latest_fetcher=fetcher)
            self.assertTrue(any("flask" in f.message
                                for f in trial.findings))

    def test_parenthesised_requires_dist_pin_is_checked(self):
        from llastraea.deps import parse_requirement
        self.assertEqual(parse_requirement("requests (==2.31.0)"),
                         ("requests", "==2.31.0"))
        self.assertEqual(
            parse_requirement("requests (==2.31.0) ; python_version>'3.8'"),
            ("requests", "==2.31.0"))

    def test_pin_in_submanifest_not_hidden_by_open_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "requirements.txt"), "w") as fh:
                fh.write("requests>=2.0\n")
            os.mkdir(os.path.join(tmp, "sub"))
            with open(os.path.join(tmp, "sub", "requirements.txt"),
                      "w") as fh:
                fh.write("requests==2.31.0\n")
            fetcher = fake_fetcher({("pypi", "requests"): "3.0.0"})
            trial = run_deps_trial(tmp, check_latest=True,
                                   latest_fetcher=fetcher)
            self.assertTrue(any(f.message.startswith("Outdated")
                                for f in trial.findings))

    def test_slow_drip_body_hits_total_deadline(self):
        import time

        from llastraea.deps import _read_capped

        class Drip:
            def read(self, size):
                time.sleep(0.05)
                return b"x"

        start = time.monotonic()
        self.assertIsNone(_read_capped(Drip(), cap=10**6, deadline=0.12))
        self.assertLess(time.monotonic() - start, 1.0)

        class Body:
            def __init__(self, data):
                self.data = data

            def read(self, size):
                chunk, self.data = self.data[:size], self.data[size:]
                return chunk

        self.assertEqual(_read_capped(Body(b"hello"), cap=10, deadline=5),
                         b"hello")
        self.assertIsNone(_read_capped(Body(b"x" * 20), cap=10, deadline=5))


if __name__ == "__main__":
    unittest.main()
