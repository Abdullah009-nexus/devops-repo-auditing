"""Change-only scans, accepted findings, branch scans and the confidence of findings."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import agent
from auditor import __version__
from auditor.checks import audit_inspected_files, credential_doubt, is_inert_sample
from auditor.ignore import parse_ignores
from auditor.render import to_comment
from auditor.repository import RepositoryError
from auditor.scan import open_repository, scan, scan_branches, scan_changes
from tests.support import default_settings
from tests.test_scan import git, write

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = "on: push\njobs:\n  a:\n    steps:\n      - uses: some/action@main\n"
# Built at run time so this file does not itself look like it holds a credential.
SECRET = "DB_PASSWORD = " + '"s3cr3t-Value-91"\n'
OTHER_SECRET = "API_TOKEN = " + '"9f8e7d6c5b4a39281706"\n'


@unittest.skipIf(shutil.which("git") is None, "git is not available")
class RepositoryCase(unittest.TestCase):
    def setUp(self):
        self.settings = default_settings()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve() / "repo"
        self.root.mkdir()
        git(self.root, "init", "-q", "-b", "main")
        self.commit(**{"app.py": "x = 1\n", "config.py": SECRET, ".github/workflows/ci.yml": WORKFLOW})

    def commit(self, **files):
        write(self.root, **files)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "change")

    def changes(self, ref="main", ignores=True):
        with open_repository(self.root, self.settings) as repository:
            return scan_changes(repository, self.settings, ref, ignores)

    def names(self, report):
        return [(v["rule_id"], v["file"]) for v in report["violations"]]

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = agent.main([*args])
        return code, out.getvalue(), err.getvalue()


class ChangedFromTests(RepositoryCase):
    def setUp(self):
        super().setUp()
        git(self.root, "switch", "-q", "-c", "feature")

    def test_old_problems_are_left_out_even_when_moved(self):
        self.commit(**{"config.py": "# moved down\n\n" + SECRET})
        self.assertEqual(self.names(self.changes()), [])

    def test_a_new_problem_in_an_already_bad_file_is_reported(self):
        self.commit(**{"config.py": SECRET + OTHER_SECRET, ".github/workflows/ci.yml": WORKFLOW + "      - uses: some/action@main\n"})
        self.assertEqual(
            sorted(self.names(self.changes())), [("CI-008", ".github/workflows/ci.yml"), ("SEC-001", "config.py")]
        )

    def test_something_the_change_removed_is_reported_as_missing(self):
        self.commit(**{"README.md": "# demo\n"})
        git(self.root, "branch", "with-readme")
        (self.root / "README.md").unlink()
        self.assertIn(("HYG-001", None), self.names(self.changes("with-readme")))
        self.assertNotIn("HYG-001", [r for r, _ in self.names(self.changes("main"))])

    def test_later_work_on_the_base_is_not_blamed_on_the_change(self):
        self.commit(**{"new.py": "y = 1\n"})
        git(self.root, "switch", "-q", "main")
        self.commit(**{"config.py": "clean = 1\n"})
        git(self.root, "switch", "-q", "feature")
        self.assertEqual(self.names(self.changes()), [])

    def test_a_change_cannot_accept_its_own_problem(self):
        accept = '[[ignore]]\nrule = "SEC-001"\nreason = "trust me"\n'
        self.commit(**{"late.py": OTHER_SECRET, ".devops-audit.toml": accept})
        self.assertEqual(self.names(self.changes()), [("SEC-001", "late.py")])

    def test_a_copy_without_a_working_folder_works_as_in_the_action(self):
        self.commit(**{"late.py": OTHER_SECRET})
        bare = self.root.parent / "bare.git"
        subprocess.run(["git", "clone", "-q", "--mirror", str(self.root), str(bare)], check=True)
        code, out, _ = self.cli("scan", str(bare), "--branch", "feature", "--changed-from", "main", "--format", "comment")
        self.assertEqual(code, 0)
        self.assertIn("1 new problem in", out)
        self.assertIn("late.py", out)

    def test_an_unknown_ref_is_an_error(self):
        self.assertEqual(self.cli("scan", str(self.root), "--changed-from", "nope")[0], 1)


class IgnoreTests(RepositoryCase):
    def test_an_accepted_finding_is_listed_with_its_reason(self):
        self.commit(**{".devops-audit.toml": '[[ignore]]\nrule = "CI-008"\nfile = ".github/*"\nreason = "our own action"\n'})
        code, out, _ = self.cli("scan", str(self.root))
        self.assertEqual(code, 0)
        self.assertIn("Ignored by .devops-audit.toml (1)", out)
        self.assertIn("our own action", out)
        self.assertNotIn("Ignored by", self.cli("scan", str(self.root), "--no-ignores")[1])

    def test_baseline_accepts_today_but_not_a_second_secret_in_the_same_file(self):
        self.commit(**{"app/[id].py": SECRET})
        text = self.cli("baseline", str(self.root), "--reason", "old, being fixed")[1]
        self.commit(**{".devops-audit.toml": text})
        report = json.loads(self.cli("scan", str(self.root), "--format", "json")[1])
        self.assertEqual(report["violations"], [])
        self.assertEqual(report["unused_ignores"], [])
        self.commit(**{"config.py": SECRET + OTHER_SECRET})
        report = json.loads(self.cli("scan", str(self.root), "--format", "json")[1])
        self.assertEqual(self.names(report), [("SEC-001", "config.py")])

    def test_bad_entries_are_refused(self):
        for text, problem in (
            ('[[ignore]]\nrule = "CI-008"\n', "reason is required"),
            ('[[ignore]]\nrule = "MAL-002"\nreason = "x"\n', "malware rules cannot"),
            ('[[ignore]]\nrule = "NOPE"\nreason = "x"\n', "not in the catalog"),
            ('[[ignore]]\nrule = "CI-008"\nreason = "x"\nfiles = "a"\n', "allowed keys"),
            ('all = true\n', "entries only"),
            ("[[", "not valid TOML"),
        ):
            with self.subTest(problem=problem), self.assertRaisesRegex(RepositoryError, problem):
                parse_ignores(text)


class BranchTests(RepositoryCase):
    def test_every_branch_is_checked_and_named(self):
        git(self.root, "switch", "-q", "-c", "bad")
        self.commit(**{"x.ttf": "function harmless() {}\n"})
        git(self.root, "switch", "-q", "main")
        with open_repository(self.root, self.settings) as repository:
            report = scan_branches(repository, self.settings, True)
        found = {name: self.names(result) for result in report["results"] for name in result["branches"]}
        self.assertEqual(found["main"], [("SEC-001", "config.py")])
        self.assertIn(("MAL-002", "x.ttf"), found["bad"])
        self.assertIn("`bad` at", self.cli("scan", str(self.root), "--all-branches")[1])

    def test_options_that_make_no_sense_together_are_refused(self):
        self.assertEqual(self.cli("scan", str(self.root), "--all-branches", "--format", "sarif")[0], 2)


class ConfidenceTests(RepositoryCase):
    def test_values_that_look_real_and_words_that_do_not(self):
        real = [("a.py", SECRET), ("a.js", "apiKey: '1b7ad4e1c89e645e351e59d40544eda1',"), ("compose.yml", "- MYSQL_PASSWORD=nextcloud")]
        words = [
            ("a.js", "const DATA_API_KEY = '.data-api';"),
            ("a.ts", "credentials: 'include',"),
            ("a.yaml", "reset_password: Нулиране на парола"),
            ("a.py", 'token = "not in"'),
            ("compose.yml", "- DATABASE_PASSWORD=/run/secrets/db-password"),
            ("compose.yml", "POSTGRES_PASSWORD: changethis1"),
            ("a.rb", "# password: 'DtEf9P8wS31iMyC'"),
        ]
        for path, text in real:
            with self.subTest(text=text):
                self.assertIsNone(credential_doubt(path, text, 1))
        for path, text in words:
            with self.subTest(text=text):
                self.assertIsNotNone(credential_doubt(path, text, 1))

    def test_a_doubtful_value_is_listed_and_not_called_verified(self):
        self.commit(**{"config.py": "x = 1\n", "button.js": "const DATA_API_KEY = '.data-api';\n"})
        with open_repository(self.root, self.settings) as repository:
            report = scan(repository, self.settings)
        status = {v["file"]: v["status"] for v in report["violations"] if v["rule_id"] == "SEC-001"}
        self.assertEqual(status, {"button.js": "unverified"})

    def test_a_linked_readme_is_a_readme(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "about.md").write_text("# demo\n")
        os.symlink("docs/about.md", self.root / "readme.md")
        self.commit()
        for branch in (None, "main"):
            with self.subTest(branch=branch), open_repository(self.root, self.settings, branch) as repository:
                self.assertNotIn(("HYG-001", None), self.names(scan(repository, self.settings)))

    def test_a_lockfile_left_out_on_purpose_is_not_a_verified_problem(self):
        self.commit(**{"package.json": '{"private": true}\n'})
        with open_repository(self.root, self.settings) as repository:
            self.assertIn(("DEP-002", None), self.names(scan(repository, self.settings)))
        self.commit(**{".npmrc": "package-lock=false\n"})
        with open_repository(self.root, self.settings) as repository:
            self.assertNotIn(("DEP-002", None), self.names(scan(repository, self.settings)))

    def test_a_file_named_just_test_counts_as_a_test(self):
        for name in ("test.js", "shop/tests.py"):
            with self.subTest(name=name):
                self.commit(**{name: "check()\n"})
                with open_repository(self.root, self.settings) as repository:
                    self.assertNotIn(("TST-001", None), self.names(scan(repository, self.settings)))
                git(self.root, "rm", "-q", name)

    def test_paths_in_comments_and_rust_tests_are_not_machine_paths(self):
        code = '/// at /home/andrew/x\nfn a() {}\n#[cfg(test)]\nmod t { const R: &str = "/home/andrew/x"; }\n'
        self.assertEqual(audit_inspected_files({"src/a.rs": code}, None, ["CFG-001"])["findings"], [])
        live = 'const R: &str = "/home/andrew/x";\n'
        self.assertEqual(len(audit_inspected_files({"src/a.rs": live}, None, ["CFG-001"])["findings"]), 1)

    def test_a_script_image_in_test_data_blocks_only_beside_a_launcher(self):
        sample = {"rule_id": "MAL-002", "file": "media/testdata/fake.png"}
        self.assertTrue(is_inert_sample(sample, [sample]))
        self.assertFalse(is_inert_sample(sample, [sample, {"rule_id": "MAL-001", "file": ".vscode/tasks.json"}]))
        self.assertFalse(is_inert_sample({"rule_id": "MAL-002", "file": "public/x.ttf"}, []))


class CommentTests(unittest.TestCase):
    def finding(self, **values):
        return {
            "rule_id": "CI-008", "severity": "medium", "file": "a.yml", "line": 1, "description": "d",
            "evidence": "e", "recommendation": "r", "status": "verified", "reason": None, **values,
        }  # fmt: skip

    def test_long_reports_are_cut_and_say_so(self):
        text = to_comment({"violations": [self.finding(line=n) for n in range(1, 200)]}, 2000)
        self.assertLessEqual(len(text), 2000)
        self.assertRegex(text, r"\d+ more not shown")

    def test_unverified_findings_are_only_counted(self):
        text = to_comment({"violations": [self.finding(), self.finding(status="unverified", file="b.yml")]}, 9000)
        self.assertIn("1 new problem in", text)
        self.assertNotIn("b.yml", text)
        self.assertIn("Also 1 unverified", text)


class ReleaseTests(unittest.TestCase):
    def test_the_changelog_covers_the_current_version(self):
        self.assertIn(f"## {__version__}", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
