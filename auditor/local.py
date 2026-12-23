"""Read-only sources for a repository already on this machine.

Nothing is checked out, run or written. Git is only asked to list and print objects:
commands that compare the working tree can run filters named in the repository's
config, so uncommitted changes are found by hashing the files here instead.
"""

from __future__ import annotations

import fnmatch
import hashlib
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from auditor.repository import (
    _LOG_FORMAT,
    RepositoryError,
    TreeBlob,
    _list_directory,
    _read_directory_file,
    _run_git,
    hardened_git_config,
    parse_git_log,
    parse_ls_links,
    parse_ls_tree,
    read_blobs,
)
from auditor.rules import load_scan
from auditor.settings import Settings


@dataclass(frozen=True)
class ScanTarget:
    """What was scanned, so a report can never be mistaken for another branch or state."""

    path: str
    branch: str | None
    commit_sha: str | None
    # None when there is no working tree to compare (another branch) or no git.
    uncommitted_changes: bool | None


class _Git:
    def __init__(self, root: Path, settings: Settings, hooks_dir: Path) -> None:
        self._base = [
            settings.repository.git_executable,
            *hardened_git_config(hooks_dir),
            # No transport at all, so a partial clone cannot fetch behind our back.
            "-c", "protocol.https.allow=never",
            # A configured signature check would start an external program.
            "-c", "log.showSignature=false",
            "-C", str(root),
        ]
        self._timeout = settings.repository.clone_timeout_seconds
        self._limit = settings.repository.max_tree_listing_bytes

    def __call__(self, *arguments: str, limit: int | None = None) -> bytes:
        return _run_git([*self._base, *arguments], arguments[0], self._timeout, limit or self._limit)

    def text(self, *arguments: str) -> str | None:
        """A one-line answer, or None when git has none (detached HEAD, no commits)."""
        try:
            return self(*arguments).decode("utf-8", errors="replace").strip() or None
        except RepositoryError:
            return None

    def names(self, *arguments: str) -> list[str]:
        return [n for n in self(*arguments).decode("utf-8", errors="replace").split("\0") if n]


class LocalSource:
    """The working tree, or another branch's objects, behind the repository interface."""

    backend = "local"
    metadata = None
    fallback_reason: str | None = None
    cleanup_note: str | None = None

    def __init__(self, path: Path, settings: Settings, branch: str | None = None) -> None:
        self.root = path.resolve()
        if not self.root.is_dir():
            raise RepositoryError(f"Not a directory: {path}")
        self._workspace = Path(tempfile.mkdtemp(prefix=settings.repository.temp_dir_prefix))
        self._git = _Git(self.root, settings, self._workspace)
        self._log_limit = settings.git_log.max_output_bytes
        self._settings = settings
        self._limit = settings.repository.max_scan_files
        self._objects: dict[str, str] = {}
        self._preloaded: dict[str, bytes] = {}
        self.links: set[str] = set()
        self._ref = "HEAD"
        try:
            top = self._git.text("rev-parse", "--show-toplevel")
            if top is None and self._is_bare():
                # A copy without a working folder, as the GitHub Actions use.
                self._open_branch(self.root, branch or "HEAD")
            elif top is None:
                self._open_folder(branch)
            elif branch is None:
                self._open_worktree(Path(top))
            else:
                self._open_branch(Path(top), branch)
        except BaseException:
            self.close()
            raise

    def _is_bare(self) -> bool:
        # --git-dir must be this folder: git also looks upwards for one.
        if self._git.text("rev-parse", "--is-bare-repository") != "true":
            return False
        return Path(self._git.text("rev-parse", "--absolute-git-dir") or "").resolve() == self.root

    def _open_folder(self, branch: str | None) -> None:
        if branch is not None:
            raise RepositoryError(f"{self.root} is not a git repository, so it has no branches.")
        files, self.truncated = _list_directory(self.root, self._limit)
        skipped = set(load_scan()["skip_directories"])
        self.files = {p: s for p, s in files.items() if skipped.isdisjoint(p.split("/")[:-1])}
        self.tracked = set(self.files)
        self.target = ScanTarget(str(self.root), None, None, None)

    def _open_worktree(self, top: Path) -> None:
        self.root = top
        self._git._base[-1] = str(top)
        committed = self._tree("HEAD") if self._git.text("rev-parse", "--verify", "HEAD") else {}
        tracked = set(self._git.names("ls-files", "-z"))
        untracked = set(self._git.names("ls-files", "-z", "--others", "--exclude-standard"))
        ignored = self._git.names("ls-files", "-z", "--others", "--ignored", "--exclude-standard")
        include = load_scan()["always_include"]
        hidden = {p for p in ignored if any(fnmatch.fnmatchcase(p, g) for g in include)}
        self.files = {}
        self.links = {name for name in tracked | untracked if (top / name).is_symlink()}
        for name in sorted(tracked | untracked | hidden):
            file = top / name
            if file.is_file() and not file.is_symlink():
                self.files[name] = file.stat().st_size
        self.truncated = len(self.files) > self._limit
        self.files = dict(list(self.files.items())[: self._limit])
        self.tracked = tracked & set(self.files)
        self.target = ScanTarget(
            str(top),
            self._git.text("symbolic-ref", "--quiet", "--short", "HEAD"),
            self._git.text("rev-parse", "--verify", "HEAD"),
            self._changed(committed, untracked),
        )

    def _changed(self, committed: dict[str, TreeBlob], untracked: set[str]) -> bool:
        if untracked or set(self._git.names("ls-files", "-z")) != set(committed):
            return True
        return any(not _same_content(self.root / name, blob.object_id) for name, blob in committed.items())

    def _open_branch(self, top: Path, branch: str) -> None:
        self.root = top
        self._git._base[-1] = str(top)
        # --end-of-options: a branch name is never read as a git option.
        sha = self._git.text("rev-parse", "--verify", "--end-of-options", f"{branch}^{{commit}}")
        if sha is None:
            raise RepositoryError(f"Branch or commit not found: {branch}")
        self._ref = sha
        blobs = list(self._tree(sha).values())
        self.truncated = len(blobs) > self._limit
        blobs = blobs[: self._limit]
        self.files = {blob.path: blob.size for blob in blobs}
        self._objects = {blob.path: blob.object_id for blob in blobs}
        self.tracked = set(self.files)
        self.target = ScanTarget(str(top), branch, sha, None)

    def _tree(self, ref: str) -> dict[str, TreeBlob]:
        listing = self._git("ls-tree", "-r", "-l", "-z", ref)
        self.links = parse_ls_links(listing)
        return {blob.path: blob for blob in parse_ls_tree(listing)}

    @property
    def default_branch(self) -> str:
        return self.target.branch or "HEAD"

    def read_bytes(self, path: str, limit: int) -> bytes:
        if path not in self.files:
            raise RepositoryError(f"File is not present in the repository tree: {path}")
        if not self._objects:
            return _read_directory_file(self.root, path, limit)
        if path in self._preloaded:
            return self._preloaded.pop(path)
        if (self.files[path] or 0) > limit:
            raise RepositoryError(f"File exceeds the {limit}-byte inspection limit: {path}")
        return self._git("cat-file", "blob", self._objects[path], limit=limit)

    def preload(self, limit: int) -> None:
        """Read every file up to ``limit`` bytes at once; no effect on a working folder."""
        guard = self._settings.guard
        blobs = [
            TreeBlob(path, object_id, self.files[path])
            for path, object_id in self._objects.items()
            if (self.files[path] or 0) <= limit
        ]
        for batch in read_blobs(self._git._base, blobs, guard.timeout_seconds, guard.max_batch_bytes):
            self._preloaded.update(batch)

    def common_ancestor(self, ref: str) -> str:
        """Where this commit and ``ref`` parted, so newer work on ``ref`` is not blamed on
        this side. ``ref`` itself when a shallow copy does not reach back that far."""
        other = self._git.text("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
        if other is None:
            raise RepositoryError(f"Branch or commit not found: {ref}")
        own = self.target.commit_sha
        return (own and self._git.text("merge-base", own, other)) or other

    def branches(self) -> dict[str, list[str]]:
        """Local and remote branch names by commit."""
        found: dict[str, list[str]] = {}
        listing = self._git("for-each-ref", "--format=%(objectname) %(symref) %(refname)", "refs/heads", "refs/remotes")
        for line in listing.decode("utf-8", errors="replace").splitlines():
            commit, symref, name = line.split(" ", 2)
            if not symref:  # origin/HEAD only points at another branch
                found.setdefault(commit, []).append(name.split("/", 2)[2])
        return found

    def commits(self, max_commits: int, path: str | None = None) -> list[dict[str, Any]]:
        if self.target.commit_sha is None:
            return []
        arguments = ["log", "-n", str(max_commits), "--name-only", _LOG_FORMAT, self._ref]
        if path is not None:
            arguments += ["--", path]
        return parse_git_log(self._git(*arguments, limit=self._log_limit).decode("utf-8", errors="replace"))

    def head_sha(self) -> str | None:
        return self.target.commit_sha

    def close(self) -> None:
        shutil.rmtree(self._workspace, ignore_errors=True)


def _same_content(file: Path, object_id: str) -> bool:
    """Whether a file's bytes hash to the committed blob, without asking git to read it."""
    try:
        data = file.read_bytes()
    except OSError:
        return False
    algorithm = "sha1" if len(object_id) == len(hashlib.sha1().hexdigest()) else "sha256"
    # A CRLF checkout of an LF blob is not a change.
    return any(
        hashlib.new(algorithm, b"blob %d\0" % len(candidate) + candidate).hexdigest() == object_id
        for candidate in (data, data.replace(b"\r\n", b"\n"))
    )
