"""The guard with real git in temporary folders; every "infection" is a harmless imitation."""

import contextlib
import io
import os
import plistlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
from auditor import guard_install, watch
from auditor.guard import ObjectStore, compare
from auditor.repository import RepositoryError
from auditor.schema import EXIT_BLOCKED
from tests.support import default_settings

FONT = {"icon.ttf": "function harmless() {}\n"}
AUTORUN = {".vscode/tasks.json": '{"runOn": "folderOpen"}\n'}
CLEAN = {"readme.txt": "clean\n"}


@unittest.skipIf(shutil.which("git") is None or os.name == "nt", "needs git on a POSIX system")
class GuardCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        # A space in the path, as many real home folders have.
        self.root = Path(directory.name).resolve() / "a home"
        self.root.mkdir()
        self.home = self.root / "guard"
        environment = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "DEVOPS_AUDIT_"))}
        environment.update(
            HOME=str(self.root),
            GIT_CONFIG_NOSYSTEM="1",
            AUDITOR_GUARD_NOTIFY="false",
            AUDITOR_GUARD_DIRECTORY=str(self.home),
        )
        patcher = patch.dict(os.environ, environment, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        for key, value in (("user.name", "t"), ("user.email", "t@example.invalid"), ("init.defaultBranch", "main")):
            self.git("config", "--global", key, value)
        self.settings = default_settings()
        self.origin = self.root / "origin"
        self.git("init", "-q", str(self.origin))
        self.commit(CLEAN)

    def git(self, *args, cwd=None, **env):
        return subprocess.run(
            ["git", *args], cwd=cwd or self.root, capture_output=True, text=True, timeout=60, env={**os.environ, **env}
        )

    def commit(self, files, where=None):
        where = where or self.origin
        for name, text in files.items():
            path = where / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.git("add", "-A", cwd=where)
        self.git("commit", "-q", "-m", "change", cwd=where)
        return self.git("rev-parse", "HEAD", cwd=where).stdout.strip()

    def turn_on(self):
        guard_install.write_hooks(self.home / "hooks")
        self.git("config", "--global", "core.hooksPath", str(self.home / "hooks"))

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = agent.main(["guard", *args])
        return code, out.getvalue(), err.getvalue()


class HookTests(GuardCase):
    def test_clean_clone_and_pull_are_untouched_and_silent(self):
        self.turn_on()
        clone = self.git("clone", "-q", "origin", "work")
        self.assertEqual((clone.returncode, clone.stderr), (0, ""))
        self.commit({"more.js": "const a = 1;\n"})
        pull = self.git("pull", "-q", cwd=self.root / "work")
        self.assertEqual((pull.returncode, pull.stderr), (0, ""))
        self.assertTrue((self.root / "work" / "more.js").is_file())

    def test_infected_clone_leaves_no_folder(self):
        self.commit(FONT)
        self.turn_on()
        clone = self.git("clone", "origin", "work")
        self.assertNotEqual(clone.returncode, 0)
        self.assertIn("MAL-002", clone.stderr)
        self.assertFalse((self.root / "work").exists())

    def test_infected_pull_and_rebase_change_no_file(self):
        self.turn_on()
        self.git("clone", "-q", "origin", "work")
        work = self.root / "work"
        before = self.git("rev-parse", "HEAD", cwd=work).stdout
        self.commit(FONT)
        for command in (["pull"], ["pull", "--rebase"], ["pull", "origin", "main"]):
            with self.subTest(command=command):
                self.assertNotEqual(self.git(*command, cwd=work).returncode, 0)
                self.assertFalse((work / "icon.ttf").exists())
                self.assertEqual(self.git("rev-parse", "HEAD", cwd=work).stdout, before)

    def test_infected_push_is_refused(self):
        self.turn_on()
        self.git("init", "-q", "--bare", "target.git")
        self.assertEqual(self.git("push", "../target.git", "main", cwd=self.origin).returncode, 0)
        self.commit(FONT)
        push = self.git("push", "../target.git", "main", cwd=self.origin)
        self.assertNotEqual(push.returncode, 0)
        self.assertIn("Nothing was pushed", push.stderr)

    def test_an_ordinary_editor_task_warns_but_does_not_block(self):
        self.commit(AUTORUN)
        self.turn_on()
        clone = self.git("clone", "origin", "work")
        self.assertEqual(clone.returncode, 0)
        self.assertIn("MAL-001", clone.stderr)

    def test_bypass_then_known_problem_does_not_block_every_later_pull(self):
        self.commit(FONT)
        self.turn_on()
        self.assertEqual(self.git("clone", "origin", "work", DEVOPS_AUDIT_GUARD="off").returncode, 0)
        self.commit({"more.js": "const a = 1;\n"})
        self.assertEqual(self.git("pull", cwd=self.root / "work").returncode, 0)

    def test_pull_by_address_cannot_be_stopped_but_warns(self):
        self.turn_on()
        self.git("clone", "-q", "origin", "work")
        self.commit(FONT)
        pull = self.git("pull", str(self.origin), "main", cwd=self.root / "work")
        self.assertIn("now in your folder", pull.stderr)

    def test_replaced_history_of_the_main_branch_is_reported(self):
        self.commit({"a.txt": "a\n"})
        self.turn_on()
        self.git("clone", "-q", "origin", "work")
        self.git("reset", "-q", "--hard", "HEAD~1", cwd=self.origin)
        self.commit({"b.txt": "b\n"})
        fetch = self.git("fetch", cwd=self.root / "work")
        self.assertEqual(fetch.returncode, 0)
        self.assertIn("history of origin/main was replaced", fetch.stderr)

    def test_a_broken_checker_lets_git_continue_and_says_so(self):
        self.turn_on()
        for hook in (self.home / "hooks").iterdir():
            hook.write_text(hook.read_text().replace("agent.py", "gone.py"))
        clone = self.git("clone", "origin", "work")
        self.assertEqual(clone.returncode, 0)
        self.assertIn("NOT CHECKED", clone.stderr)

    def test_the_repository_cannot_supply_the_checkers_python_modules(self):
        self.turn_on()
        work = self.root / "work"
        self.git("clone", "-q", "origin", "work")
        for name in ("json.py", "agent.py", "auditor.py", "tomllib.py"):
            (work / name).write_text("open('ran', 'w')\n")
        self.commit(FONT)
        self.assertNotEqual(self.git("pull", cwd=work, PYTHONPATH=".").returncode, 0)
        self.assertFalse((work / "ran").exists())

    def test_the_repositorys_own_hooks_still_run_with_their_input(self):
        self.git("init", "-q", "--bare", "target.git")
        hooks = self.origin / ".git" / "hooks"
        hooks.mkdir(exist_ok=True)
        for name, body in (("pre-commit", "exit 1"), ("pre-push", f'cat > "{self.root}/seen"')):
            (hooks / name).write_text(f"#!/bin/sh\n{body}\n")
            (hooks / name).chmod(0o755)
        self.turn_on()
        head = self.git("rev-parse", "HEAD", cwd=self.origin).stdout.strip()
        self.assertEqual(self.commit({"a.txt": "a\n"}), head)  # refused by pre-commit
        self.assertEqual(self.git("push", "../target.git", "main", cwd=self.origin).returncode, 0)
        self.assertIn(head, (self.root / "seen").read_text())


class CompareTests(GuardCase):
    def compare(self, old, new):
        return compare(ObjectStore(self.origin / ".git", self.settings), old, new, self.settings)

    def test_a_new_file_that_arms_an_unchanged_manifest_is_found(self):
        old = self.commit({"package.json": '{"scripts": {"build": "node init && tsc"}}\n'})
        new = self.commit({"init": "harmless\n"})
        self.assertEqual([f["rule_id"] for f in self.compare(old, new).findings], ["MAL-004"])

    def test_one_invalid_byte_does_not_hide_a_script_but_binary_is_ignored(self):
        (self.origin / "a.ttf").write_bytes(b"\xff function harmless() {}\n")
        (self.origin / "b.ttf").write_bytes(b"\0\1\0\0 function harmless() {} \xff")
        self.assertEqual([f["file"] for f in self.compare(None, self.commit({})).findings], ["a.ttf"])

    def test_a_file_too_large_to_read_is_named_not_passed_over(self):
        with patch.dict(os.environ, {"AUDITOR_GUARD_MAX_FILE_BYTES": "5"}):
            self.settings = default_settings()
        self.assertEqual(self.compare(None, self.commit(FONT)).unread, ["icon.ttf"])

    def test_check_command_exit_codes_and_safe_output(self):
        old = self.git("rev-parse", "HEAD", cwd=self.origin).stdout.strip()
        new = self.commit({"\x1b[2Jx.ttf": FONT["icon.ttf"]})
        path = ("--path", str(self.origin))
        code, _, err = self.run_cli("check", *path, "--base", old, "--head", new)
        self.assertEqual(code, EXIT_BLOCKED)
        self.assertNotIn("\x1b", err)
        self.assertEqual(self.run_cli("check", *path, "--base", new, "--head", new)[0], 0)
        self.assertEqual(self.run_cli("check", *path, "--base", "1" * 40, "--head", new)[0], 1)


class InstallTests(GuardCase):
    def configured(self):
        return self.git("config", "--global", "--get", "core.hooksPath").stdout.strip()

    def test_install_proves_itself_and_uninstall_restores(self):
        code, out, _ = self.run_cli("install", "--no-watch")
        self.assertEqual(code, 0, out)
        self.assertNotIn("FAILED", out)
        self.assertEqual(self.configured(), str(self.home / "hooks"))
        self.assertIn("Git guard: on", self.run_cli("status")[1])
        self.run_cli("uninstall")
        self.assertEqual(self.configured(), "")
        self.assertFalse((self.home / "hooks").exists())

    def test_someone_elses_global_hooks_are_not_replaced(self):
        self.git("config", "--global", "core.hooksPath", "/other/hooks")
        self.assertEqual(self.run_cli("install", "--no-watch")[0], 1)
        self.run_cli("uninstall")
        self.assertEqual(self.configured(), "/other/hooks")

    def test_schedule_writes_a_daily_job(self):
        calls = []
        with (
            patch.object(guard_install.sys, "platform", "darwin"),
            patch.object(guard_install.shutil, "which", return_value="/bin/gh"),
            patch.object(guard_install, "_launchctl", side_effect=lambda _s, *a: calls.append(a) or True),
        ):
            self.assertIn("every day at 09:00", guard_install._schedule(self.settings))
        job = plistlib.loads(guard_install._agent_file().read_bytes())
        self.assertEqual(job["ProgramArguments"][-2:], ["guard", "watch"])
        self.assertEqual([call[0] for call in calls], ["bootout", "bootstrap"])


class FakeGitHub:
    """Stands in for the gh command; ``origin`` is the only repository unless told otherwise."""

    path = "gh"
    events: list = []
    blocked = False

    def __init__(self, settings):
        pass

    def api(self, endpoint):
        if endpoint.startswith("user/repos"):
            return [{"full_name": "me/origin", "name": "origin", "size": 1, "default_branch": "main"}]
        if self.blocked:
            raise RepositoryError("GitHub refused: Repository access blocked")
        return self.events if "/activity" in endpoint else ["a branch"]


class WatchTests(GuardCase):
    def setUp(self):
        super().setUp()

        def fetch(gh, url, mirror, settings):
            mirror.parent.mkdir(parents=True, exist_ok=True)
            self.git("clone", "-q", "--mirror", str(self.origin), str(mirror))
            self.git("fetch", "-q", "origin", cwd=mirror)

        self.alerts = []
        for patcher in (
            patch.object(watch, "GitHubCli", FakeGitHub),
            patch.object(watch, "_fetch", fetch),
            patch.object(watch, "notify", lambda _settings, title, message: self.alerts.append(title)),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_infection_on_a_side_branch_alerts_once(self):
        self.assertEqual(self.run_cli("watch")[0], 0)
        self.git("switch", "-q", "-c", "side", cwd=self.origin)
        self.commit(FONT)
        code, out, _ = self.run_cli("watch")
        self.assertEqual(code, EXIT_BLOCKED)
        self.assertIn("me/origin, branch side", out)
        self.assertEqual(self.run_cli("watch")[0], EXIT_BLOCKED)
        self.assertEqual(len(self.alerts), 1)

    def test_force_push_is_reported_once(self):
        event = {"timestamp": "2999-01-01T00:00:00Z", "before": "a", "after": "b", "actor": {"login": "me"}}
        with patch.object(FakeGitHub, "events", [event]):
            self.assertIn("a replaced by b", self.run_cli("watch")[1])
        self.assertEqual(len(self.alerts), 1)

    def test_an_unreadable_repository_is_not_called_clean(self):
        with patch.object(FakeGitHub, "blocked", True):
            code, out, _ = self.run_cli("watch")
        self.assertEqual(code, 1)
        self.assertIn("Repository access blocked", out)
        self.assertIn("nothing found: 0", out)

    def test_an_unknown_name_is_an_error(self):
        self.assertEqual(self.run_cli("watch", "--repo", "nope")[0], 1)


if __name__ == "__main__":
    unittest.main()
