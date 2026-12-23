"""Version 1 keeps its shape and lists only proven findings; version 2 says which is which."""

import unittest

from auditor.report import build_detailed_report, build_report, validate_report_shape
from auditor.schema import Finding

URL = "https://github.com/example/project"


def finding(**overrides):
    values = dict(
        rule_id="CI-008", category="security", severity="medium", file="ci.yml", line=3,
        description="d", evidence="uses: a/b@main", recommendation="r",
    )
    values.update(overrides)
    return Finding(**values)


class ReportVersionTests(unittest.TestCase):
    def setUp(self):
        self.findings = [finding(), finding(line=9, status="unverified", reason="no check")]

    def test_version_1_lists_verified_findings_with_the_original_fields(self):
        report = build_report(URL, self.findings)
        validate_report_shape(report)
        self.assertEqual([v["line"] for v in report["violations"]], [3])
        self.assertNotIn("status", report["violations"][0])

    def test_version_2_lists_everything_with_status_and_commit(self):
        report = build_detailed_report(URL, self.findings, "a" * 40)
        validate_report_shape(report)
        self.assertEqual([v["status"] for v in report["violations"]], ["verified", "unverified"])
        self.assertEqual(report["commit_sha"], "a" * 40)
        self.assertEqual(
            report["violations"][0]["evidence_refs"],
            [{"file": "ci.yml", "line": 3, "quote": "uses: a/b@main"}],
        )


if __name__ == "__main__":
    unittest.main()
