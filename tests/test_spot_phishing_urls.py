import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from spot_phishing_urls import analyze_url  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


class AnalyzeUrlTests(unittest.TestCase):
    def test_legit_brand_domain_is_low(self):
        report = analyze_url("https://www.paypal.com/signin")
        self.assertEqual(report.verdict, "low")

    def test_brand_in_subdomain_of_other_domain_is_high(self):
        report = analyze_url("https://paypal.com.secure-login.example.xyz/verify")
        self.assertEqual(report.verdict, "high")
        self.assertTrue(any("paypal" in f.reason for f in report.findings))

    def test_at_sign_hides_real_host(self):
        report = analyze_url("https://www.google.com@evil.example/login")
        self.assertEqual(report.verdict, "high")
        self.assertTrue(any("'@'" in f.reason for f in report.findings))

    def test_raw_ip_over_http(self):
        report = analyze_url("http://192.0.2.10/login")
        self.assertIn(report.verdict, ("medium", "high"))
        self.assertTrue(any("IP address" in f.reason for f in report.findings))

    def test_shortener_flagged(self):
        report = analyze_url("https://bit.ly/3abcXYZ")
        self.assertTrue(any("shortener" in f.reason for f in report.findings))

    def test_punycode_flagged(self):
        report = analyze_url("https://xn--pypal-4ve.example/")
        self.assertTrue(any("punycode" in f.reason for f in report.findings))

    def test_plain_site_is_low(self):
        report = analyze_url("https://en.wikipedia.org/wiki/Phishing")
        self.assertEqual(report.verdict, "low")
        self.assertEqual(report.score, 0)

    def test_scheme_less_input(self):
        report = analyze_url("example.com/about")
        self.assertEqual(report.verdict, "low")

    def test_empty_input(self):
        self.assertEqual(analyze_url("  ").verdict, "high")


class CliTests(unittest.TestCase):
    def run_cli(self, *args, stdin=""):
        return subprocess.run(
            [sys.executable, str(ROOT / "spot_phishing_urls.py"), *args],
            input=stdin, capture_output=True, text=True,
        )

    def test_cli_high_risk_exit_code(self):
        result = self.run_cli("https://apple.com.verify-account.example.top/login")
        self.assertEqual(result.returncode, 1)
        self.assertIn("HIGH", result.stdout)

    def test_cli_json_and_stdin(self):
        result = self.run_cli("--json", stdin="https://example.com/\n")
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(data[0]["verdict"], "low")


if __name__ == "__main__":
    unittest.main()
