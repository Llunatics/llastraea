import os
import tempfile
import unittest

from llastraea.redact import is_placeholder, redact_value
from llastraea.secrets import run_secrets_trial


class TestRedact(unittest.TestCase):
    def test_masks_middle(self):
        masked = redact_value("ghp_" + "abcdefghijklmnopqrst")
        self.assertNotIn("abcdefghijklmnopqrst", masked)
        self.assertTrue(masked.startswith("gh"))
        self.assertTrue(masked.endswith("st"))

    def test_short_fully_masked(self):
        self.assertEqual(redact_value("abc"), "****")

    def test_placeholders(self):
        self.assertTrue(is_placeholder("example-key-123"))
        self.assertTrue(is_placeholder("changeme123"))
        self.assertTrue(is_placeholder("test-key-123456"))
        self.assertFalse(is_placeholder("aB3$xY9qW2zR7tU"))
        # Substring traps: a real credential that merely contains a
        # placeholder word must NOT be dismissed as a placeholder.
        self.assertFalse(is_placeholder("MySecretKey99"))
        self.assertFalse(is_placeholder("contest-token-987654321"))


class TestSecretsTrial(unittest.TestCase):
    def _project(self, files):
        tmp = tempfile.TemporaryDirectory()
        for name, content in files.items():
            path = os.path.join(tmp.name, name)
            os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(name) else None
            mode = "wb" if isinstance(content, bytes) else "w"
            with open(path, mode) as fh:
                fh.write(content)
        return tmp

    def test_detects_aws_key_and_redacts(self):
        secret = "AKIA" + "Z7Q9W2X4K5M8N1P3"
        tmp = self._project({"config.py": f"KEY = '{secret}'\n"})
        try:
            trial = run_secrets_trial(tmp.name, include_history=False)
            self.assertTrue(trial.findings)
            for finding in trial.findings:
                self.assertNotIn(secret, finding.evidence)
            self.assertEqual(trial.verdict, "Guilty")
        finally:
            tmp.cleanup()

    def test_substring_placeholder_words_still_flagged(self):
        # Values are built at runtime: literal assignment lines in this
        # test file would otherwise trip the tool's own self-scan.
        pw = "My" + "SecretKey99"
        ak = "contest-" + "token-987654321"
        tmp = self._project({"config.py": f"password = '{pw}'\napi_key = '{ak}'\n"})
        try:
            trial = run_secrets_trial(tmp.name, include_history=False)
            self.assertEqual(len(trial.findings), 2)
        finally:
            tmp.cleanup()

    def test_placeholder_not_flagged(self):
        tmp = self._project({"config.py": "password = 'changeme123'\napi_key = 'example-key-123'\n"})
        try:
            trial = run_secrets_trial(tmp.name, include_history=False)
            self.assertEqual(trial.findings, [])
            self.assertEqual(trial.verdict, "Trusted")
        finally:
            tmp.cleanup()

    def test_binary_file_skipped(self):
        tmp = self._project({"data.bin": b"\x00\x01" + b"AKIA" + b"Z7Q9W2X4K5M8N1P3" + b"\x00"})
        try:
            trial = run_secrets_trial(tmp.name, include_history=False)
            self.assertEqual(trial.findings, [])
        finally:
            tmp.cleanup()

    def test_huge_file_skipped(self):
        tmp = self._project({"big.txt": "x" * (1_048_577) + " " + "AKIA" + "Z7Q9W2X4K5M8N1P3"})
        try:
            trial = run_secrets_trial(tmp.name, include_history=False)
            self.assertEqual(trial.findings, [])
        finally:
            tmp.cleanup()

    def test_private_key_flagged_without_value(self):
        tmp = self._project({"key.pem": "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIBOgIBAA\n"})
        try:
            trial = run_secrets_trial(tmp.name, include_history=False)
            self.assertTrue(any(f.severity == "critical" for f in trial.findings))
        finally:
            tmp.cleanup()



class TestEntropyDetection(unittest.TestCase):
    """Unknown credential formats: entropy inside secret assignments."""

    def setUp(self):
        # Built at runtime so this file does not trip the self-scan.
        self.unknown = "xK9m" + "Q2vLp7Rt4Zw8Nb3Hs6Yd5Fj"
        tmp_helper = TestSecretsTrial()
        self._project = tmp_helper._project

    def _trial(self, files):
        tmp = self._project(files)
        try:
            return run_secrets_trial(tmp.name, include_history=False)
        finally:
            tmp.cleanup()

    def test_entropy_function(self):
        from llastraea.secrets import shannon_entropy
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)
        self.assertGreater(shannon_entropy(self.unknown), 4.2)

    def test_unknown_format_flagged_medium_and_masked(self):
        trial = self._trial(
            {"config.py": f"client_secret = '{self.unknown}'\n"})
        self.assertEqual(len(trial.findings), 1)
        finding = trial.findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertIn("entropy", finding.message)
        self.assertNotIn(self.unknown, finding.evidence)
        self.assertEqual(trial.verdict, "Caution")

    def test_camel_case_json_and_env_hex(self):
        hex_secret = "9f2ac41b" + "d807e35a6c19f04d2b7e8a51c3"
        trial = self._trial({
            "app.json": '{"signingKey": "' + self.unknown + '"}\n',
            ".env": f"WEBHOOK_SECRET={hex_secret}\n",
        })
        self.assertEqual(len(trial.findings), 2)

    def test_low_entropy_and_keyboard_walk_not_flagged(self):
        trial = self._trial({"config.py": (
            "client_secret = 'correcthorsebatterystaple'\n"
            "api_secret = 'qwertyuiopasdfghjklzxcvbnm'\n"
        )})
        self.assertEqual(trial.findings, [])

    def test_non_secret_names_not_flagged(self):
        lines = "".join(
            f"{name} = '{self.unknown}'\n"
            for name in ("password_hash", "public_key", "token_type",
                         "cache_key", "secret_name", "session_id")
        )
        trial = self._trial({"config.py": lines})
        self.assertEqual(trial.findings, [])

    def test_hash_shaped_values_allowlisted(self):
        digest = "9f2ac41bd807e35a6c19f04d2b7e8a51" * 2
        trial = self._trial({"config.py": (
            f"api_secret = 'sha256:{digest}'\n"
            "session_secret = '550e8400-e29b-41d4-a716-446655440000'\n"
        )})
        self.assertEqual(trial.findings, [])

    def test_lockfile_allowlisted(self):
        trial = self._trial({
            "package-lock.json":
                '{"client_secret": "' + self.unknown + '"}\n',
        })
        self.assertEqual(trial.findings, [])

    def test_known_format_not_double_counted(self):
        token = "ghp_" + "aB3xY9qW2zR7tU5vN8mK4pL6"
        trial = self._trial({"config.py": f"auth_token = '{token}'\n"})
        self.assertEqual(len(trial.findings), 1)
        self.assertEqual(trial.findings[0].severity, "critical")

    def test_long_single_token_line_is_not_quadratic(self):
        # A hex blob / minified line must not hang the assignment
        # regex: unbounded name matching backtracked at every offset
        # (20k chars took 11 s before the fix).
        import time

        from llastraea.secrets import _scan_text

        start = time.time()
        findings = _scan_text("a" * 50000, "blob.js:1", "blob.js")
        self.assertEqual(findings, [])
        self.assertLess(time.time() - start, 5)

    def test_concatenated_and_head_noun_names(self):
        lines = "".join(
            f"{name} = '{self.unknown}'\n"
            for name in ("CLIENTSECRET", "AUTHTOKEN", "privatekey",
                         "webhook_signature_secret")
        )
        trial = self._trial({"config.py": lines})
        self.assertEqual(len(trial.findings), 4)
        # Identifier-shaped and unrelated names stay quiet.
        quiet = "".join(
            f"{name} = '{self.unknown}'\n"
            for name in ("clientsecretid", "passwordhash", "secretary",
                         "tokenizer_config", "signature", "auth_header")
        )
        trial = self._trial({"config.py": quiet})
        self.assertEqual(trial.findings, [])

    def test_prefixed_hex_and_base32_flagged(self):
        digest = "9f2ac41bd807e35a6c19f04d2b7e8a51" * 2
        base32 = "JBSWY3DPEHPK3PXQ" + "K7M2N5R8T4W6Y3A9"
        trial = self._trial({"config.py": (
            f"private_key = '0x{digest}'\n"
            f"totp_secret = '{base32}'\n"
        )})
        self.assertEqual(len(trial.findings), 2)

    def test_bearer_header_flagged_once_and_masked(self):
        trial = self._trial({"http.txt": (
            f"Authorization: Bearer {self.unknown}\n"
            "Authorization: Bearer ${TOKEN_FROM_ENV}\n"
        )})
        self.assertEqual(len(trial.findings), 1)
        self.assertIn("bearer", trial.findings[0].message)
        self.assertNotIn(self.unknown, trial.findings[0].evidence)

    def test_environ_subscript_and_colon_value(self):
        trial = self._trial({"config.py": (
            f'os.environ["CLIENT_SECRET"] = "{self.unknown}"\n'
            f"WEBHOOK_SECRET=abc:{self.unknown}:xyz\n"
            f'2FA_SECRET = "{self.unknown}"\n'
            f"--client-secret={self.unknown}\n"
            f'_client_secret = "{self.unknown}"\n'
        )})
        self.assertEqual(len(trial.findings), 5)

    def test_env_reference_and_url_not_flagged(self):
        trial = self._trial({"config.py": (
            "secret = os.environ['MY_SECRET_VALUE_HERE']\n"
            "api_secret = 'https://example.com/xK9mQ2vLp7Rt4Zw8'\n"
        )})
        self.assertEqual(trial.findings, [])


if __name__ == "__main__":
    unittest.main()
