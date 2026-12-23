import json
import tempfile
import unittest
from pathlib import Path
from phishlens.analyzer import analyze
from phishlens.cli import main

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

class AnalyzerTests(unittest.TestCase):
    def test_benign(self):
        report = analyze(SAMPLES / "benign.eml")
        self.assertEqual(report["risk_score"], 0)
        self.assertEqual(report["reported_authentication"]["spf"], ["pass"])
        self.assertEqual(len(report["urls"]), 1)
    def test_suspicious(self):
        report = analyze(SAMPLES / "mismatched.eml")
        self.assertEqual(report["risk_score"], 100)
        self.assertIn("reply_domain_mismatch", {f["code"] for f in report["findings"]})
        self.assertIn("executable_attachment", {f["code"] for f in report["findings"]})
        self.assertEqual(report["risk"], "high")
        self.assertIn("192[.]0[.]2[.]10", report["urls"][0]["url"])
    def test_unknown_authentication(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sample.eml"
            path.write_bytes(b"From: desk@example.org\n\nHello")
            self.assertIn("authentication_unknown", {f["code"] for f in analyze(path)["findings"]})
    def test_cli_json(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.json"
            self.assertEqual(main(["analyze", str(SAMPLES / "benign.eml"), "--json", str(out)]), 0)
            self.assertEqual(json.loads(out.read_text())["risk"], "low")
    def test_missing(self):
        self.assertEqual(main(["analyze", "not_found.eml"]), 2)

if __name__ == "__main__":
    unittest.main()
