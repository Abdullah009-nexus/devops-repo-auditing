"""Desktop notifications, for problems found while nobody is looking at a terminal."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from auditor.repository import RepositoryError, run_program
from auditor.settings import Settings

# The text is passed as arguments and never becomes part of the script.
_APPLESCRIPT = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"


def guard_home(settings: Settings) -> Path:
    return Path(settings.guard.directory).expanduser()


def notify(settings: Settings, title: str, message: str) -> None:
    if not settings.guard.notify:
        return
    if shutil.which("osascript"):
        command = ["osascript", "-e", _APPLESCRIPT, title, message]
    elif shutil.which("notify-send"):
        command = ["notify-send", "--", title, message]
    else:
        return
    try:
        run_program(command, settings.guard.timeout_seconds)
    except RepositoryError:
        pass  # the same message was printed; a missing pop-up must not stop git


def notify_once(settings: Settings, key: str, title: str, message: str) -> None:
    """Once per key: editors fetch every few minutes and would repeat the same alert."""
    name = hashlib.sha256(key.encode("utf-8")).hexdigest()
    marker = guard_home(settings) / "notified" / name
    if marker.exists():
        return
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    except OSError:
        pass
    notify(settings, title, message)
