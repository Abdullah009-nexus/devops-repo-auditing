"""The daily watch: every repository the signed-in GitHub user owns, on every branch.

It uses the GitHub CLI's own login, so no token is stored here. Branches are fetched as git
objects into private bare copies; no file of a watched repository is ever written out.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from auditor.guard import ObjectStore, compare, describe, printable
from auditor.notify import guard_home, notify
from auditor.repository import RepositoryError, _run_git, hardened_git_config, run_program
from auditor.schema import EXIT_BLOCKED
from auditor.settings import Settings


@dataclass
class Result:
    infected: list[str] = field(default_factory=list)
    rewritten: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)
    clean: int = 0
    # Stable names for the problems above, so a known one does not alert every day.
    keys: set[str] = field(default_factory=set)

    def add(self, other: Result) -> None:
        self.infected += other.infected
        self.rewritten += other.rewritten
        self.unchecked += other.unchecked
        self.clean += other.clean
        self.keys |= other.keys

    def text(self, when: str) -> str:
        lines = [f"devops-audit watch, {when}"]
        for title, items in (
            ("INFECTED: do not open these branches", self.infected),
            ("MAIN BRANCH HISTORY REPLACED (force-push) since the last watch: was this you?", self.rewritten),
            ("NOT CHECKED", self.unchecked),
        ):
            if items:
                lines += [f"\n{title}", *items]
        lines.append(f"\nRepositories with nothing found: {self.clean}. The rules cover known patterns only.")
        return "\n".join(lines) + "\n"


class GitHubCli:
    def __init__(self, settings: Settings) -> None:
        found = shutil.which("gh")
        if found is None:
            raise RepositoryError("the GitHub CLI (gh) is not installed; the watch uses its login")
        self.path = found
        self._timeout = settings.guard.timeout_seconds

    def api(self, endpoint: str) -> list[Any]:
        status, output = run_program([self.path, "api", "--paginate", "--slurp", endpoint], self._timeout)
        if status != 0:
            raise RepositoryError(f"GitHub refused {endpoint.partition('?')[0]}: {_reason(output)}")
        # --slurp gives one list per page.
        return [item for page in json.loads(output) for item in page]


def _reason(body: bytes) -> str:
    """GitHub's own explanation, such as a repository its staff have blocked."""
    try:
        answer = json.loads(body)
        return printable((answer[0] if isinstance(answer, list) else answer)["message"])
    except (ValueError, KeyError, IndexError, TypeError):
        return "no reason given; check `gh auth status`"


def _fetch(gh: GitHubCli, url: str, mirror: Path, settings: Settings) -> None:
    git = settings.repository.git_executable
    limits = (settings.guard.timeout_seconds, settings.repository.max_tree_listing_bytes)
    if not mirror.is_dir():
        mirror.parent.mkdir(parents=True, exist_ok=True)
        _run_git([git, "init", "--quiet", "--bare", str(mirror)], "init", *limits)
    helper = f"!{shlex.quote(gh.path)} auth git-credential"
    _run_git(
        [
            git,
            *hardened_git_config(Path(os.devnull)),
            # After the hardened options, which clear every other helper.
            "-c", f"credential.{settings.github.clone_root}.helper={helper}",
            "-c", "gc.auto=0",
            "-c", "maintenance.auto=false",
            f"--git-dir={mirror}",
            # Only the newest commit of each branch: its files are what could run.
            "fetch", "--quiet", "--prune", "--no-tags", "--depth", "1",
            "--", url, "+refs/heads/*:refs/heads/*",
        ],
        "fetch",
        *limits,
    )


def _branches(store: ObjectStore) -> dict[str, list[str]]:
    """Branch names by commit, so branches at the same commit are read once."""
    found: dict[str, list[str]] = {}
    for line in store.git("for-each-ref", "--format=%(objectname) %(refname:short)", "refs/heads").splitlines():
        commit, _, name = line.partition(" ")
        found.setdefault(commit, []).append(name)
    return found


def _rewrites(gh: GitHubCli, name: str, branch: str, since: str) -> list[dict[str, Any]]:
    query = {"activity_type": "force_push", "ref": f"refs/heads/{branch}", "per_page": "100"}
    events = gh.api(f"repos/{name}/activity?{urllib.parse.urlencode(query)}")
    # Same ISO format in UTC on both sides, so text order is time order.
    return [event for event in events if event["timestamp"] > since]


def watch(settings: Settings, only: list[str] | None = None) -> int:
    """Check every owned repository; returns EXIT_BLOCKED if any is infected."""
    home = guard_home(settings)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    first = (now - timedelta(days=settings.guard.watch_lookback_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    state_file = home / "watch-state.json"
    state = _load_state(state_file)
    result = Result()
    try:
        gh = GitHubCli(settings)
        repositories = gh.api("user/repos?affiliation=owner&per_page=100")
    except RepositoryError as exc:
        notify(settings, "Repository watch did not run", str(exc))
        raise
    if only:
        repositories = [r for r in repositories if r["full_name"] in only or r["name"] in only]
        if not repositories:
            raise RepositoryError(f"you own no repository named {', '.join(only)}")

    def run(repository: dict[str, Any]) -> tuple[Result, bool]:
        # Each repository gets its own result, so the threads share nothing.
        found = Result()
        try:
            _watch_one(gh, repository, state["seen"].get(repository["full_name"], first), found, settings)
        except (RepositoryError, KeyError, ValueError) as exc:
            # What was found before the failure stays in the report.
            found.unchecked.append(f"  {repository['full_name']}: {printable(exc)}")
            return found, False
        return found, True

    with ThreadPoolExecutor(settings.guard.watch_workers) as pool:
        for repository, (found, finished) in zip(repositories, pool.map(run, repositories)):
            result.add(found)
            if finished:
                state["seen"][repository["full_name"]] = stamp
    text = result.text(now.astimezone().strftime("%Y-%m-%d %H:%M"))
    print(text, end="")
    fresh = result.keys - set(state["alerted"])
    if fresh:
        notify(settings, "Repository watch found a problem", f"{len(fresh)} new. Run: devops-audit guard status")
    # Kept for repositories left out or not reached this time; dropped once they are clean.
    kept = set(state["alerted"]) if only or result.unchecked else set()
    state["alerted"] = sorted(kept | result.keys)
    home.mkdir(parents=True, exist_ok=True)
    if not only:
        (home / "last-watch.txt").write_text(text, encoding="utf-8")
    _save_state(state_file, state)
    if result.infected:
        return EXIT_BLOCKED
    return 1 if result.unchecked else 0


def _watch_one(gh: GitHubCli, repository: dict[str, Any], since: str, result: Result, settings: Settings) -> None:
    name = repository["full_name"]
    if repository["size"] > settings.repository.max_repo_size_mb * 1024:
        raise RepositoryError("larger than repository.max_repo_size_mb")
    if not gh.api(f"repos/{name}/branches?per_page=100"):
        result.clean += 1  # nothing was ever pushed
        return
    mirror = guard_home(settings) / "mirrors" / f"{name}.git"
    _fetch(gh, f"{settings.github.clone_root}/{name}.git", mirror, settings)
    store = ObjectStore(mirror, settings)
    problems = 0
    for commit, branches in _branches(store).items():
        verdict = compare(store, None, commit, settings)
        if verdict.unread:
            result.unchecked.append(f"  {name}: {len(verdict.unread)} file(s) too large to read")
        if verdict.blocking(settings):
            problems += 1
            result.infected.append(f"  {name}, branch {', '.join(map(printable, sorted(branches)))}")
            result.infected += [f"  {describe(finding)}" for finding in verdict.findings]
            result.keys.update(f"{name} {branch} {commit}" for branch in branches)
    for event in _rewrites(gh, name, repository["default_branch"], since):
        problems += 1
        actor = (event.get("actor") or {}).get("login", "unknown")
        result.rewritten.append(
            f"  {name}, {event['timestamp']}, by {actor}: {event['before']} replaced by {event['after']}"
        )
        result.keys.add(f"{name} rewrite {event['after']} {event['timestamp']}")
    result.clean += not problems


def _load_state(path: Path) -> dict[str, Any]:
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        return {"seen": dict(state["seen"]), "alerted": list(state["alerted"])}
    except (OSError, ValueError, KeyError, TypeError):
        return {"seen": {}, "alerted": []}


def _save_state(path: Path, state: dict[str, Any]) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
    temporary.replace(path)
