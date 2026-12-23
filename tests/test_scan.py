"""Local scanning against real temporary git repositories; nothing leaves the machine."""

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
from auditor.render import to_markdown, to_sarif
from auditor.scan import open_repository, scan, verify
from tests.support import default_settings

GAP = " " * 200
# Built at run time so this file does not itself look like it holds a credential.
PASSWORD_LINE = "DB_PASSWORD = " + '"s3cr3t-Value-91"'


def git(root: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    return subprocess.run(
        ["git", "-C", str(root), *identity, *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def write(root: Path, **files: str) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@unittest.skipIf(shutil.which("git") is None, "git is not available")
class ScanTests(unittest.TestCase):
    def setUp(self):
        self.settings = default_settings()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        git(self.root, "init", "-q", "-b", "main")
        write(self.root, **{"app.py": "x = 1\n", "README.md": "# demo\n", ".gitignore": ".env\n.vscode/\n"})
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "first")

    def scan(self, branch=None):
        with open_repository(self.root, self.settings, branch) as repository:
            return scan(repository, self.settings)

    def found(self, report, status="verified"):
        return {(v["rule_id"], v["file"]) for v in report["violations"] if v["status"] == status}

    def test_report_names_the_branch_commit_and_clean_state(self):
        report = self.scan()
        self.assertEqual(report["target"]["branch"], "main")
        self.assertEqual(report["commit_sha"], git(self.root, "rev-parse", "HEAD"))
        self.assertFalse(report["target"]["uncommitted_changes"])
        self.assertIn(("TST-001", None), self.found(report))

    def test_uncommitted_work_is_scanned_and_flagged(self):
        write(self.root, **{"config.py": PASSWORD_LINE + "\n"})
        report = self.scan()
        self.assertTrue(report["target"]["uncommitted_changes"])
        self.assertIn(("SEC-001", "config.py"), self.found(report))
        self.assertNotIn("s3cr3t-Value-91", json.dumps(report))

    def test_an_ignored_env_file_is_not_reported_but_an_ignored_task_file_is(self):
        write(self.root, **{".env": "TOKEN=abc123def456\n", ".vscode/tasks.json": '{"runOn": "folderOpen"}\n'})
        report = self.scan()
        files = {v["file"] for v in report["violations"]}
        self.assertNotIn(".env", files)
        self.assertIn(("MAL-001", ".vscode/tasks.json"), self.found(report))

    def test_another_branch_is_read_without_checking_it_out(self):
        git(self.root, "switch", "-q", "-c", "other")
        write(self.root, **{"eslint.config.mjs": f"export default [];{GAP}var hidden = 1;\n"})
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "second")
        git(self.root, "switch", "-q", "main")
        report = self.scan("other")
        self.assertIn(("MAL-003", "eslint.config.mjs"), self.found(report))
        self.assertEqual(report["target"]["branch"], "other")
        self.assertFalse((self.root / "eslint.config.mjs").exists())
        self.assertNotIn(("MAL-003", "eslint.config.mjs"), self.found(self.scan()))

    def test_commands_in_the_repository_config_are_never_run(self):
        marker = self.root / "ran"
        command = f"touch '{marker}'"
        for key in ("core.fsmonitor", "filter.x.clean", "filter.x.smudge", "diff.external", "gpg.program"):
            git(self.root, "config", key, command)
        write(self.root, **{".gitattributes": "* filter=x\n", "app.py": "x = 2\n"})
        self.scan()
        self.scan("main")
        self.assertFalse(marker.exists())

    def test_credentials_in_test_code_are_not_called_verified(self):
        write(self.root, **{"tests/test_db.py": PASSWORD_LINE + "\n"})
        report = self.scan()
        self.assertIn(("SEC-001", "tests/test_db.py"), self.found(report, "unverified"))

    def test_verify_separates_true_claims_from_false_ones(self):
        claims = [
            {"rule_id": "TST-001"},
            {"rule_id": "HYG-001"},
            {"rule_id": "CI-008", "file": "app.py", "line": 1, "quote": "x = 1"},
            {"rule_id": "NOPE-1"},
            "text",
        ]
        with open_repository(self.root, self.settings) as repository:
            report = verify(repository, self.settings, claims)
        self.assertEqual(self.found(report), {("TST-001", None)})
        self.assertEqual([r["index"] for r in report["rejected"]], [1, 2, 3, 4])
        self.assertIn("Rejected (4)", to_markdown(report))

    def test_folder_without_git_is_scanned_and_has_no_branches(self):
        shutil.rmtree(self.root / ".git")
        self.assertIsNone(self.scan()["target"]["branch"])
        with self.assertRaisesRegex(Exception, "no branches"):
            self.scan("main")

    def test_sarif_holds_verified_findings_with_a_location(self):
        report = self.scan()
        results = to_sarif(report, ["README.md", "app.py"])["runs"][0]["results"]
        self.assertEqual(len(results), sum(v["status"] == "verified" for v in report["violations"]))
        for result in results:
            self.assertTrue(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])

    def test_repository_text_cannot_forge_report_sections(self):
        report = self.scan()
        report["violations"][0].update(file="a\n## Verified (0)", line=1, evidence="```\n## Fake")
        text = to_markdown(report)
        self.assertNotIn("\n## Fake", text)
        self.assertEqual(text.count("\n## Verified"), 1)

    def test_scan_command_runs_without_any_api_key(self):
        output = io.StringIO()
        with patch.dict("os.environ", {}, clear=False), contextlib.redirect_stdout(output):
            self.assertEqual(agent.main(["scan", str(self.root), "--format", "json"]), 0)
        self.assertEqual(json.loads(output.getvalue())["target"]["branch"], "main")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(agent.main(["scan", str(self.root), "--branch=-x"]), 1)


if __name__ == "__main__":
    unittest.main()
