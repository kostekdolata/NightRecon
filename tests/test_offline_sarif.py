"""Local-only SARIF intake tests using synthetic documents."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from red_night_app.offline_sarif import summarize_sarif


class TestOfflineSarif(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.report = Path(temp.name) / "test.sarif"

    def save(self, document):
        self.report.write_text(json.dumps(document), encoding="utf-8")

    def test_counts_multiple_runs_without_exposing_source_content(self):
        self.save({"version": "2.1.0", "runs": [
            {"tool": {"driver": {"name": "Fixture"}}, "results": [
                {"level": "error", "message": {"text": "secret source"}},
                {"message": {"text": "No explicit level"}},
            ]},
            {"tool": {"driver": {"name": "Fixture"}}, "results": [
                {"level": "note", "message": {"text": "Informational"}},
                {"kind": "pass", "level": "none", "message": {"text": "Passed"}},
            ]},
        ]})
        summary = summarize_sarif(self.report)
        self.assertEqual(summary.runs, 2)
        self.assertEqual(summary.counts, (1, 0, 1, 1, 1))
        self.assertNotIn("secret source", summary.describe())
        self.assertNotIn("secret source", summary.to_json())
        self.assertEqual(json.loads(summary.to_json()), {
            "schema": "rednight.offline-sarif-summary.v1",
            "runs": 2,
            "recorded_results": 4,
            "explicit_levels": {"error": 1, "warning": 0, "note": 1, "none": 1},
            "level_not_stated": 1,
        })

    def test_rejects_invalid_results_and_unknown_levels(self):
        for results in ({}, [0], [{"level": []}], [{"level": "critical"}]):
            with self.subTest(results=results):
                self.save({"version": "2.1.0", "runs": [{"results": results}]})
                with self.assertRaises(ValueError):
                    summarize_sarif(self.report)

    def test_handles_valid_empty_report(self):
        self.save({"version": "2.1.0", "runs": []})
        self.assertEqual(summarize_sarif(self.report).counts, (0, 0, 0, 0, 0))

    def test_rejects_invalid_json_and_other_versions(self):
        self.report.write_bytes(b'{"version": "2.1.0", "runs": NaN}')
        with self.assertRaises(ValueError):
            summarize_sarif(self.report)
        self.save({"version": "1.0.0", "runs": []})
        with self.assertRaises(ValueError):
            summarize_sarif(self.report)

    def test_checks_size_before_parsing(self):
        self.report.write_bytes(b" " * 33)
        with patch("red_night_app.offline_sarif._MAX_BYTES", 32):
            with self.assertRaisesRegex(ValueError, "up to"):
                summarize_sarif(self.report)
