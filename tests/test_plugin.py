"""The Claude Code plugin: its files agree with the package and its launcher works anywhere."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from auditor import __version__

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "bin" / "devops-audit"


def load(name: str) -> dict:
    return json.loads((ROOT / ".claude-plugin" / name).read_text(encoding="utf-8"))


class ManifestTests(unittest.TestCase):
    def test_version_matches_the_package(self):
        # Users get an update only when this number changes.
        self.assertEqual(load("plugin.json")["version"], __version__)

    def test_marketplace_offers_this_plugin_with_its_skill(self):
        entry = load("marketplace.json")["plugins"][0]
        self.assertEqual((entry["name"], entry["source"]), (load("plugin.json")["name"], "./"))
        self.assertTrue((ROOT / "skills" / entry["name"] / "SKILL.md").is_file())


class LauncherTests(unittest.TestCase):
    def launcher(self):
        if os.name != "nt":
            return [str(LAUNCHER)]
        # Claude Code on Windows runs commands in the shell that comes with Git.
        return [str(Path(shutil.which("git")).parents[1] / "bin" / "sh.exe"), str(LAUNCHER)]

    def run_in(self, folder, *args, **env):
        return subprocess.run([*self.launcher(), *args], cwd=folder, env={**os.environ, **env}, capture_output=True, text=True, timeout=60)

    def test_it_ignores_python_files_of_the_audited_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("json.py", "agent.py", "auditor.py"):
                Path(folder, name).write_text("open('ran', 'w')\n", encoding="utf-8")
            result = self.run_in(folder, "scan", ".", PYTHONPATH=".")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(Path(folder, "ran").exists())

    def test_without_a_new_enough_python_it_says_so(self):
        with tempfile.TemporaryDirectory() as folder:
            # Git's shell on Windows brings its own tools.
            for name in () if os.name == "nt" else ("dirname", "sh"):
                os.symlink(f"/usr/bin/{name}" if Path(f"/usr/bin/{name}").exists() else f"/bin/{name}", Path(folder, name))
            result = self.run_in(folder, "--version", PATH=folder)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Python 3.11 or newer", result.stderr)

    def test_it_prints_and_reads_text_outside_the_system_encoding(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "deploy-日本.sh").write_text("cd /Users/someone/project\n", encoding="utf-8")
            command = [*self.launcher(), "scan", ".", "--format", "markdown"]
            done = subprocess.run(command, cwd=folder, capture_output=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("deploy-日本.sh", done.stdout.decode("utf-8"))

    @unittest.skipUnless(os.name == "nt", "only Windows looks for programs in the current folder")
    def test_it_never_runs_programs_of_the_audited_folder(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            for command in (["init", "-q", "-b", "right-git"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "first"]):
                subprocess.run(["git", *command], cwd=folder, check=True, timeout=60)
            # Any program will do: it only has to be the wrong one.
            for name in ("git.exe", "python.exe", "py.exe", "python3.exe"):
                shutil.copy(Path(os.environ["SYSTEMROOT"], "System32", "whoami.exe"), Path(folder, name))
            # First that the danger is real: a plain call from this folder gets the wrong git.
            probe = "import subprocess; print(subprocess.run(['git', '--version'], capture_output=True, text=True).stdout)"
            plain = subprocess.run([sys.executable, "-c", probe], cwd=folder, capture_output=True, text=True, timeout=60)
            self.assertNotIn("git version", plain.stdout)
            result = self.run_in(folder, "scan", ".", "--format", "json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["target"]["branch"], "right-git")


@unittest.skipUnless(os.name == "nt", "cmd and PowerShell exist only on Windows")
class WindowsLauncherTests(LauncherTests):
    """The same promises for the launcher that PowerShell and cmd use."""

    def launcher(self):
        return [str(LAUNCHER.with_suffix(".cmd"))]


if __name__ == "__main__":
    unittest.main()
