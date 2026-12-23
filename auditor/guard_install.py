"""Turning the guard on and off for this user: git's global hooks folder and a daily job."""

from __future__ import annotations

import os
import plistlib
import shlex
import shutil
import sys
import tempfile
from pathlib import Path

from auditor.notify import guard_home
from auditor.repository import RepositoryError, run_program
from auditor.settings import Settings

_SHIM = Path(__file__).with_name("hooks") / "hook.sh"
_ENTRY = Path(__file__).resolve().parent.with_name("agent.py")
_LABEL = "devops-audit.guard.watch"
# Every client hook, because core.hooksPath replaces the repository's own folder and the
# shim has to pass each of them on. push-to-checkout and proc-receive are left out: git
# changes behaviour when they merely exist.
_HOOKS = (
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
    "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout",
    "post-merge", "pre-push", "post-rewrite", "pre-auto-gc", "sendemail-validate",
    "reference-transaction", "pre-receive", "update", "post-receive", "post-update",
    "post-index-change",
)  # fmt: skip


def _config(settings: Settings, *arguments: str) -> tuple[int, str]:
    """The user's own git configuration, which the audit's hardened git never reads."""
    command = [settings.repository.git_executable, "config", *arguments]
    status, output = run_program(command, settings.guard.timeout_seconds)
    return status, output.decode("utf-8", errors="replace").strip()


def _set_global_hooks(settings: Settings, *arguments: str) -> None:
    if _config(settings, "--global", *arguments)[0] != 0:
        raise RepositoryError("git refused to change core.hooksPath in the global configuration")


def _global_hooks(settings: Settings) -> str:
    return _config(settings, "--global", "--get", "core.hooksPath")[1]


def write_hooks(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    text = _SHIM.read_text(encoding="utf-8")
    text = text.replace("@PYTHON@", shlex.quote(sys.executable)).replace("@ENTRY@", shlex.quote(str(_ENTRY)))
    for name in _HOOKS:
        hook = folder / name
        hook.write_text(text, encoding="utf-8")
        hook.chmod(0o755)


def self_test(folder: Path, settings: Settings) -> dict[str, bool]:
    """Whether this machine's git really stops a clone, a pull and a push, tried on a
    harmless imitation in a temporary folder."""
    with tempfile.TemporaryDirectory(prefix=settings.repository.temp_dir_prefix) as name:
        root = Path(name)
        quiet = dict(os.environ, AUDITOR_GUARD_NOTIFY="false", GIT_CONFIG_GLOBAL=os.devnull)
        # The caller may itself be inside a repository or have the guard switched off.
        for variable in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "DEVOPS_AUDIT_GUARD"):
            quiet.pop(variable, None)

        def git(*arguments: str, guarded: bool = False) -> bool:
            hooks = folder if guarded else os.devnull
            options = ("-c", f"core.hooksPath={hooks}", "-c", "user.name=t", "-c", "user.email=t@example.invalid")
            signing = ("-c", "commit.gpgsign=false")
            command = [settings.repository.git_executable, *options, *signing, *arguments]
            return run_program(command, settings.guard.timeout_seconds, environment=quiet, directory=root)[0] == 0

        def commit(message: str, file: str, text: str) -> None:
            (root / "origin" / file).write_text(text, encoding="utf-8")
            git("-C", "origin", "add", "-A")
            git("-C", "origin", "commit", "--quiet", "-m", message)

        git("init", "--quiet", "origin")
        commit("clean", "readme.txt", "clean\n")
        # If a clean clone fails, "blocked" below would prove nothing.
        clean = git("clone", "--quiet", "origin", "work", guarded=True) and (root / "work" / "readme.txt").is_file()
        commit("imitation", "icon.ttf", "function harmless() {}\n")
        git("-C", "work", "pull", "--quiet", guarded=True)
        pull = clean and not (root / "work" / "icon.ttf").exists()
        git("clone", "--quiet", "origin", "infected", guarded=True)
        clone = clean and not (root / "infected" / "icon.ttf").exists()
        git("init", "--quiet", "--bare", "target")
        pushed = git("-C", "origin", "push", "--quiet", "../target", "HEAD:refs/heads/x", guarded=True)
        return {"clean clone works": clean, "clone": clone, "pull": pull, "push": clean and not pushed}


def _agent_file() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{_LABEL}.plist"


def _launchctl(settings: Settings, *arguments: str) -> bool:
    return run_program(["launchctl", *arguments], settings.guard.timeout_seconds)[0] == 0


def _schedule(settings: Settings) -> str:
    command = [sys.executable, "-E", "-s", str(_ENTRY), "guard", "watch"]
    hour, minute = settings.guard.watch_hour, settings.guard.watch_minute
    if shutil.which("gh") is None:
        return "Daily watch: NOT set up. Install the GitHub CLI, run `gh auth login`, then install again."
    if sys.platform != "darwin":
        line = f"{minute} {hour} * * * PATH={shlex.quote(os.environ['PATH'])} {shlex.join(command)}"
        return f"Daily watch: NOT set up automatically on this system. Add this line with `crontab -e`:\n  {line}"
    log = str(guard_home(settings) / "watch.log")
    # launchd runs a missed job when the computer wakes up.
    job = {
        "Label": _LABEL,
        "ProgramArguments": command,
        "StartCalendarInterval": {"Hour": hour, "Minute": minute},
        # launchd's own PATH has neither Homebrew's git nor gh.
        "EnvironmentVariables": {"PATH": os.environ["PATH"]},
        "StandardOutPath": log,
        "StandardErrorPath": log,
    }
    target = _agent_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(plistlib.dumps(job))
    domain = f"gui/{os.getuid()}"
    _launchctl(settings, "bootout", f"{domain}/{_LABEL}")
    if not _launchctl(settings, "bootstrap", domain, str(target)):
        return "Daily watch: NOT set up, launchd refused the job."
    return f"Daily watch: on, every day at {hour:02}:{minute:02}."


def install(settings: Settings, schedule: bool = True) -> int:
    if os.name == "nt":
        raise RepositoryError("the guard has not been tried on Windows, so it does not install there yet")
    folder = guard_home(settings) / "hooks"
    current = _global_hooks(settings)
    if current and Path(current).expanduser() != folder:
        raise RepositoryError(
            f"git already uses the global hooks folder {current}. Installing would switch those hooks off, "
            "so nothing was changed."
        )
    write_hooks(folder)
    results = self_test(folder, settings)
    for name, passed in results.items():
        print(f"Self-test, {name}: {'ok' if passed else 'FAILED'}")
    if not results["clean clone works"]:
        shutil.rmtree(folder)
        raise RepositoryError("the hooks break an ordinary clone here, so they were not turned on")
    _set_global_hooks(settings, "core.hooksPath", str(folder))
    print("Git guard: on, for every repository of this user.")
    if not all(results.values()):
        print("  A FAILED action above is not stopped by this version of git; it only warns at best.")
    if schedule:
        print(_schedule(settings))
    return 0 if all(results.values()) else 1


def uninstall(settings: Settings) -> int:
    folder = guard_home(settings) / "hooks"
    current = _global_hooks(settings)
    if current and Path(current).expanduser() == folder:
        _set_global_hooks(settings, "--unset", "core.hooksPath")
    if folder.is_dir():
        shutil.rmtree(folder)
    if _agent_file().exists():
        _launchctl(settings, "bootout", f"gui/{os.getuid()}/{_LABEL}")
        _agent_file().unlink()
    print(f"Git guard and daily watch: off. The watch's private copies are still in {guard_home(settings)}.")
    return 0


def status(settings: Settings) -> int:
    folder = guard_home(settings) / "hooks"
    current = _global_hooks(settings)
    on = bool(current) and Path(current).expanduser() == folder and folder.is_dir()
    print(f"Git guard: {'on' if on else 'off'}")
    own = _config(settings, "--local", "--get", "core.hooksPath")[1]
    if on and own:
        print(f"  NOT ACTIVE in this repository: it sets its own hooks folder ({own}).")
    print(f"Daily watch: {'on' if _agent_file().exists() else 'not scheduled by this tool'}")
    last = guard_home(settings) / "last-watch.txt"
    print(last.read_text(encoding="utf-8") if last.is_file() else "No watch has run yet.")
    return 0
