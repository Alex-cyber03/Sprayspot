"""Sigma rule rendering and the checked-in rules under rules/."""

from __future__ import annotations

import unittest

from sprayspot.models import DetectionConfig
from sprayspot.sigma import render_sigma, render_sigma_documents
from tests.helpers import ROOT, run_cli

DEFAULTS = DetectionConfig()


class SigmaRenderTests(unittest.TestCase):
    def test_checked_in_rules_match_the_default_thresholds(self):
        entra = (ROOT / "rules" / "entra_password_spray.yml").read_text(encoding="utf-8")
        okta = (ROOT / "rules" / "okta_password_spray.yml").read_text(encoding="utf-8")
        self.assertEqual(entra, render_sigma(DEFAULTS, "entra"))
        self.assertEqual(okta, render_sigma(DEFAULTS, "okta"))

    def test_default_rules_name_products_and_thresholds(self):
        entra = render_sigma(DEFAULTS, "entra")
        okta = render_sigma(DEFAULTS, "okta")
        self.assertIn("title: Microsoft Entra ID Password Spraying", entra)
        self.assertIn("product: azure", entra)
        self.assertIn("service: signinlogs", entra)
        self.assertIn("ResultType:", entra)
        self.assertIn("50126", entra)
        self.assertIn("timeframe: 60m", entra)
        self.assertIn(">= 5", entra)
        self.assertIn("# sprayspot-window-minutes: 60", entra)
        self.assertIn("# sprayspot-min-accounts: 5", entra)
        self.assertIn("# sprayspot-max-attempts-per-account: 3", entra)
        self.assertIn("author: Sprayspot contributors", entra)

        self.assertIn("title: Okta Password Spraying", okta)
        self.assertIn("product: okta", okta)
        self.assertIn("eventType: user.session.start", okta)
        self.assertIn("outcome.result: FAILURE", okta)
        self.assertIn("count(actor.alternateId) by client.ipAddress >= 5", okta)
        self.assertNotIn("product: azure", okta)
        self.assertNotIn("title: Okta", entra)

    def test_custom_thresholds_are_written_into_the_rule(self):
        config = DetectionConfig(window_minutes=15, min_accounts=8, max_attempts_per_account=2)
        rule = render_sigma(config, "entra")
        self.assertIn("at least 8 distinct accounts within 15 minutes", rule)
        self.assertIn("at most 2 failed attempts", rule)
        self.assertIn("timeframe: 15m", rule)
        self.assertIn(">= 8", rule)
        self.assertIn("# sprayspot-window-minutes: 15", rule)
        self.assertIn("# sprayspot-min-accounts: 8", rule)
        self.assertIn("# sprayspot-max-attempts-per-account: 2", rule)

    def test_auto_emits_both_documents(self):
        rendered = render_sigma_documents(DEFAULTS, "auto")
        self.assertIn("title: Microsoft Entra ID Password Spraying", rendered)
        self.assertIn("\n---\n", rendered)
        self.assertIn("title: Okta Password Spraying", rendered)
        self.assertEqual(render_sigma_documents(DEFAULTS, "okta"), render_sigma(DEFAULTS, "okta"))


class SigmaCliTests(unittest.TestCase):
    def test_emit_sigma_uses_active_thresholds_without_a_log_file(self):
        result = run_cli(
            "--emit-sigma",
            "--source",
            "entra",
            "--window-minutes",
            "15",
            "--min-accounts",
            "8",
            "--max-attempts-per-account",
            "2",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("timeframe: 15m", result.stdout)
        self.assertIn("# sprayspot-min-accounts: 8", result.stdout)
        self.assertIn("# sprayspot-max-attempts-per-account: 2", result.stdout)
        self.assertNotIn("title: Okta Password Spraying", result.stdout)

    def test_emit_sigma_auto_includes_both_products(self):
        result = run_cli("--emit-sigma", "--log-type", "auto")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, render_sigma_documents(DEFAULTS, "auto"))

    def test_log_type_alias_selects_okta(self):
        result = run_cli("--emit-sigma", "--log-type", "okta")
        self.assertIn("product: okta", result.stdout)
        self.assertNotIn("product: azure", result.stdout)


if __name__ == "__main__":
    unittest.main()
