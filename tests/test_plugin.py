"""The Claude Code plugin: its files agree with the package and its launcher works anywhere."""

import json
import os
import subprocess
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


@unittest.skipIf(os.name == "nt", "the launcher is a POSIX shell script")
class LauncherTests(unittest.TestCase):
    def run_in(self, folder, *args, **env):
        return subprocess.run([str(LAUNCHER), *args], cwd=folder, env={**os.environ, **env}, capture_output=True, text=True, timeout=60)

    def test_it_ignores_python_files_of_the_audited_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("json.py", "agent.py", "auditor.py"):
                Path(folder, name).write_text("open('ran', 'w')\n", encoding="utf-8")
            result = self.run_in(folder, "scan", ".", PYTHONPATH=".")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(Path(folder, "ran").exists())

    def test_without_a_new_enough_python_it_says_so(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("dirname", "sh"):
                os.symlink(f"/usr/bin/{name}" if Path(f"/usr/bin/{name}").exists() else f"/bin/{name}", Path(folder, name))
            result = self.run_in(folder, "--version", PATH=folder)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Python 3.11 or newer", result.stderr)


if __name__ == "__main__":
    unittest.main()
