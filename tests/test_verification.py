"""Claims the validator used to accept, each against a repository that disproves it."""

import unittest

from auditor.verdict import REJECTED, UNVERIFIED, VERIFIED
from eval.claims.__main__ import SPLITS, judge, load_split, score_split


def verdict(claim_id: str) -> str:
    for split in SPLITS:
        data = load_split(split)
        for claim in data["claims"]:
            if claim["id"] == claim_id:
                return judge(data["repos"][claim["repo"]], claim)[0]
    raise KeyError(claim_id)


class FormerlyAcceptedClaimTests(unittest.TestCase):
    def test_missing_tests_ci_and_key_claims_are_rejected(self):
        for claim_id in ("d22", "d23", "d31"):
            with self.subTest(claim=claim_id):
                self.assertEqual(verdict(claim_id), REJECTED)

    def test_quoted_lines_that_do_not_show_the_problem_are_rejected(self):
        for claim_id in ("d32", "d33", "d35"):
            with self.subTest(claim=claim_id):
                self.assertEqual(verdict(claim_id), REJECTED)

    def test_a_rule_without_a_check_is_never_verified(self):
        self.assertEqual(verdict("d21"), UNVERIFIED)

    def test_proof_next_to_the_cited_line_is_followed(self):
        self.assertEqual(verdict("h06"), VERIFIED)


def judged(files: dict[str, str], rule: str, **claim) -> str:
    repo = {"files": {path: text.split("\n") for path, text in files.items()}, "authors": ["a"]}
    return judge(repo, {"id": "t", "rule": rule, **claim})[0]


class EdgeCaseTests(unittest.TestCase):
    def test_a_readme_or_data_file_under_tests_is_not_a_test(self):
        files = {"app.py": "x = 1", "tests/README.md": "soon", "tests/data.json": "{}"}
        self.assertEqual(judged(files, "TST-001"), VERIFIED)

    def test_a_platform_flag_does_not_make_a_tagged_image_untagged(self):
        files = {"Dockerfile": "FROM --platform=linux/amd64 python:3.12"}
        self.assertEqual(judged(files, "BLD-003", file="Dockerfile", at="FROM"), REJECTED)

    def test_continue_on_error_false_is_not_a_broken_gate(self):
        files = {".github/workflows/ci.yml": "      continue-on-error: false"}
        claim = dict(file=".github/workflows/ci.yml", at="continue")
        self.assertEqual(judged(files, "CI-004", **claim), REJECTED)


class LabelledClaimTests(unittest.TestCase):
    def test_no_false_claim_is_verified_and_no_true_claim_rejected(self):
        for split in SPLITS:
            with self.subTest(split=split):
                self.assertEqual(score_split(split).surprises, [])


if __name__ == "__main__":
    unittest.main()
