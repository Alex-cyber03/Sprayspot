"""CLI tests against the sample logs and synthetic stdin."""

from __future__ import annotations

import ast
import contextlib
import io
import json
import shutil
import unittest

from sprayspot import __version__
from sprayspot.cli import main
from tests.helpers import ROOT, SAMPLES, run_cli

_STDLIB_ROOTS = {
    "__future__",
    "argparse",
    "ast",
    "collections",
    "contextlib",
    "csv",
    "dataclasses",
    "datetime",
    "io",
    "json",
    "os",
    "pathlib",
    "re",
    "shutil",
    "subprocess",
    "sys",
    "tempfile",
    "unittest",
}


class SampleCliTests(unittest.TestCase):
    def test_entra_text_report_flags_only_the_spray(self):
        result = run_cli(str(SAMPLES / "entra_signins.json"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Scanned 34 sign-in events (25 failed, 9 succeeded) across 1 file.", result.stdout)
        self.assertIn("[HIGH] 203.0.113.80 (alert 1)", result.stdout)
        self.assertIn("distinct accounts: 8", result.stdout)
        self.assertIn("failed attempts: 9 (max 2, avg 1.12 per account)", result.stdout)
        self.assertIn("user03@example.com (2)", result.stdout)
        self.assertIn("user05@example.com at 2026-06-15T14:15:00Z", result.stdout)
        self.assertIn("Totals: 1 high, 0 medium.", result.stdout)
        self.assertNotIn("203.0.113.50", result.stdout)
        self.assertNotIn("198.51.100.30", result.stdout)
        self.assertNotIn("192.0.2.10", result.stdout)

    def test_entra_csv_matches_json_report(self):
        from_json = run_cli(str(SAMPLES / "entra_signins.json"))
        from_csv = run_cli(str(SAMPLES / "entra_signins.csv"))
        self.assertEqual(from_json.returncode, 0)
        self.assertEqual(from_json.stdout, from_csv.stdout)

    def test_okta_text_report_flags_only_the_spray(self):
        result = run_cli(str(SAMPLES / "okta_systemlog.json"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Scanned 29 sign-in events (21 failed, 8 succeeded) across 1 file.", result.stdout)
        self.assertIn("[HIGH] 203.0.113.90 (alert 1)", result.stdout)
        self.assertIn("distinct accounts: 6", result.stdout)
        self.assertIn("failed attempts: 6 (max 1, avg 1.00 per account)", result.stdout)
        self.assertIn("user24@example.com at 2026-06-15T16:20:00Z", result.stdout)
        self.assertNotIn("203.0.113.60", result.stdout)
        self.assertNotIn("198.51.100.70", result.stdout)

    def test_okta_csv_matches_json_report(self):
        from_json = run_cli(str(SAMPLES / "okta_systemlog.json"))
        from_csv = run_cli(str(SAMPLES / "okta_systemlog.csv"))
        self.assertEqual(from_json.stdout, from_csv.stdout)

    def test_json_output_for_every_sample(self):
        expected = {
            "entra_signins.json": ("203.0.113.80", 8, "user05@example.com"),
            "entra_signins.csv": ("203.0.113.80", 8, "user05@example.com"),
            "okta_systemlog.json": ("203.0.113.90", 6, "user24@example.com"),
            "okta_systemlog.csv": ("203.0.113.90", 6, "user24@example.com"),
        }
        for name, (source_ip, accounts, success_user) in expected.items():
            with self.subTest(sample=name):
                result = run_cli(str(SAMPLES / name), "--json")
                self.assertEqual(result.returncode, 0, result.stderr)
                payload = json.loads(result.stdout)
                self.assertEqual(payload["summary"]["alert_count"], 1)
                self.assertEqual(payload["summary"]["high_severity_alerts"], 1)
                self.assertEqual(payload["thresholds"]["window_minutes"], 60)
                alert = payload["alerts"][0]
                self.assertEqual(alert["source_ip"], source_ip)
                self.assertEqual(alert["severity"], "high")
                self.assertEqual(alert["distinct_accounts"], accounts)
                self.assertEqual(alert["post_spray_successes"][0]["username"], success_user)
                self.assertEqual(alert["post_spray_successes"][0]["source_ip"], source_ip)

    def test_mixed_files_report_both_campaigns(self):
        result = run_cli(
            str(SAMPLES / "entra_signins.json"),
            str(SAMPLES / "okta_systemlog.csv"),
            "--json",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["summary"]["files_read"], 2)
        self.assertEqual(payload["summary"]["events_scanned"], 63)
        self.assertEqual(
            [alert["source_ip"] for alert in payload["alerts"]],
            ["203.0.113.80", "203.0.113.90"],
        )

    def test_lower_min_accounts_surfaces_the_near_miss(self):
        result = run_cli(str(SAMPLES / "entra_signins.json"), "--min-accounts", "3", "--json")
        payload = json.loads(result.stdout)
        self.assertEqual(
            [(alert["source_ip"], alert["severity"]) for alert in payload["alerts"]],
            [("198.51.100.30", "medium"), ("203.0.113.80", "high")],
        )
        self.assertNotIn("203.0.113.50", result.stdout)

    def test_readme_embeds_the_sample_reports(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        entra = run_cli(str(SAMPLES / "entra_signins.json"))
        entra_json = run_cli(str(SAMPLES / "entra_signins.json"), "--json")
        okta = run_cli(str(SAMPLES / "okta_systemlog.json"))
        self.assertIn(entra.stdout.strip(), readme)
        self.assertIn(entra_json.stdout.strip(), readme)
        self.assertIn(okta.stdout.strip(), readme)


class InvocationTests(unittest.TestCase):
    def test_stdin_ndjson(self):
        line = json.dumps(
            {
                "createdDateTime": "2026-06-15T10:00:00Z",
                "userPrincipalName": "alice@example.com",
                "ipAddress": "192.0.2.10",
                "status": {"errorCode": 0},
            }
        )
        result = run_cli("--json", stdin=line + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["summary"]["events_scanned"], 1)
        self.assertEqual(payload["summary"]["alert_count"], 0)
        self.assertIn("No password spray detected.", run_cli(stdin=line + "\n").stdout)

    def test_missing_file_and_invalid_json(self):
        missing = run_cli("samples/missing.json")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("not a file", missing.stderr)

        invalid = run_cli("-", stdin="{")
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("invalid JSON", invalid.stderr)

    def test_rejects_nonpositive_thresholds_and_conflicting_output(self):
        rejected = run_cli("--window-minutes", "0", str(SAMPLES / "entra_signins.json"))
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("positive", rejected.stderr)

        conflict = run_cli("--json", "--emit-sigma")
        self.assertEqual(conflict.returncode, 2)
        self.assertIn("cannot be combined", conflict.stderr)

    def test_version_and_module_entrypoint(self):
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), f"sprayspot {__version__}")

    def test_main_return_code_for_a_clean_run(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(SAMPLES / "okta_systemlog.csv"), "--json"]), 0)

    def test_console_script_when_installed(self):
        script = shutil.which("sprayspot")
        if script is None:
            self.skipTest("sprayspot console script is not installed")
        import subprocess

        completed = subprocess.run(
            [script, str(SAMPLES / "entra_signins.csv")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("[HIGH] 203.0.113.80", completed.stdout)

    def test_package_metadata_stays_dependency_free(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "0.1.0"', text)
        self.assertIn("dependencies = []", text)
        self.assertNotIn("authors", text.lower())
        self.assertIn('sprayspot = "sprayspot.cli:main"', text)

    def test_runtime_imports_are_stdlib_only(self):
        for path in (ROOT / "src").rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                modules: list[str] = []
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    if node.level or node.module is None:
                        continue
                    modules = [node.module]
                else:
                    continue
                for module in modules:
                    root_name = module.split(".", 1)[0]
                    if root_name == "sprayspot":
                        continue
                    self.assertIn(root_name, _STDLIB_ROOTS, f"{path.name} imports {module}")


if __name__ == "__main__":
    unittest.main()
