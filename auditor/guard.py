"""The guard: malware checks on what a clone, pull, push or merge is about to bring in.

Git downloads objects first and writes files later. Everything here reads objects, so a
bad commit is judged before any of its files exist in the working folder.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from auditor.checks import audit_inspected_files, is_package_manifest, may_hold_malware
from auditor.notify import notify_once
from auditor.repository import (
    RepositoryError,
    TreeBlob,
    _run_git,
    git_environment,
    hardened_git_config,
    parse_ls_tree,
    run_program,
)
from auditor.rules import load_catalog
from auditor.schema import EXIT_BLOCKED
from auditor.settings import Settings

Tree = Mapping[str, TreeBlob]


@dataclass(frozen=True)
class Verdict:
    findings: list[dict[str, Any]] = field(default_factory=list)
    # Files a malware rule covers that were too large to read.
    unread: list[str] = field(default_factory=list)

    def blocking(self, settings: Settings) -> bool:
        return any(f["severity"] in settings.guard.block_severities for f in self.findings)


class ObjectStore:
    """Read-only access to one git directory's objects; nothing is checked out or fetched."""

    def __init__(self, git_dir: Path, settings: Settings) -> None:
        self._base = [
            settings.repository.git_executable,
            *hardened_git_config(Path(os.devnull)),
            # A partial clone must not download missing objects behind our back.
            "-c", "protocol.https.allow=never",
            f"--git-dir={git_dir}",
        ]
        self._settings = settings

    def git(self, *arguments: str) -> str:
        output = _run_git(
            [*self._base, *arguments],
            arguments[0],
            self._settings.guard.timeout_seconds,
            self._settings.repository.max_tree_listing_bytes,
        )
        return output.decode("utf-8", errors="replace")

    def commit(self, name: str) -> str | None:
        """The full commit id ``name`` stands for, or None if there is no such commit."""
        try:
            found = self.git("rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}")
        except RepositoryError:
            return None
        return found.strip() or None

    def tree(self, commit: str) -> dict[str, TreeBlob]:
        listing = self.git("ls-tree", "-r", "-l", "-z", commit).encode("utf-8")
        return {blob.path: blob for blob in parse_ls_tree(listing)}

    def is_rewrite(self, old: str, new: str) -> bool:
        """Whether history was replaced: ``new`` does not contain ``old``."""
        if self.git("rev-parse", "--is-shallow-repository").strip() == "true":
            return False  # the connecting commits may simply not be here
        try:
            return self.git("merge-base", old, new).strip() != old
        except RepositoryError:
            return True  # no common ancestor at all

    def texts(self, blobs: Iterable[TreeBlob]) -> Iterator[dict[str, str]]:
        """File contents by path, a bounded amount at a time."""
        batch: list[TreeBlob] = []
        size = 0
        for blob in blobs:
            if batch and size + (blob.size or 0) > self._settings.guard.max_batch_bytes:
                yield self._read(batch)
                batch, size = [], 0
            batch.append(blob)
            size += blob.size or 0
        if batch:
            yield self._read(batch)

    def _read(self, blobs: list[TreeBlob]) -> dict[str, str]:
        # One process for all files: one per file takes minutes on a large repository.
        status, output = run_program(
            [*self._base, "cat-file", "--batch"],
            self._settings.guard.timeout_seconds,
            stdin="".join(f"{blob.object_id}\n" for blob in blobs).encode("ascii"),
            environment=git_environment(),
        )
        if status != 0:
            raise RepositoryError(f"git cat-file exited with status {status}")
        texts: dict[str, str] = {}
        position = 0
        for blob in blobs:
            end = output.index(b"\n", position)
            header = output[position:end].split()
            if len(header) != 3:
                raise RepositoryError(f"git object {blob.object_id} is missing")
            start = end + 1
            position = start + int(header[2]) + 1
            text = _text(output[start : position - 1])
            if text is not None:
                texts[blob.path] = text
        return texts


def _text(data: bytes) -> str | None:
    """Text to search, or None for real binary data.

    One invalid byte must not hide a script, so only a NUL marks a file as binary:
    font and image formats have them in their headers.
    """
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None if b"\0" in data else data.decode("utf-8", errors="replace")


def _malware_rules() -> list[str]:
    return [rule.id for rule in load_catalog().rules if rule.id.startswith("MAL-")]


def _find(store: ObjectStore, tree: Tree, paths: Iterable[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for files in store.texts(tree[path] for path in sorted(paths)):
        findings += audit_inspected_files(files, sorted(tree), _malware_rules())["findings"]  # type: ignore[arg-type]
    return findings


def _key(finding: Mapping[str, Any]) -> tuple[Any, ...]:
    # Not the line: moving old code down a file does not make it new.
    return finding["rule_id"], finding["file"], finding["evidence"]


def compare(store: ObjectStore, old: str | None, new: str, settings: Settings) -> Verdict:
    """Malware in commit ``new`` that ``old`` did not have; without ``old``, all of it."""
    after = store.tree(new)
    before: Tree = store.tree(old) if old else {}
    relevant = [
        path
        for path, blob in after.items()
        if may_hold_malware(path)
        # A manifest is read even if unchanged: the file it runs may have just been added.
        and (is_package_manifest(path) or path not in before or before[path].object_id != blob.object_id)
    ]
    limit = settings.guard.max_file_bytes
    unread = sorted(path for path in relevant if (after[path].size or 0) > limit)
    readable = set(relevant) - set(unread)
    findings = _find(store, after, readable)
    if findings and before:
        known = {
            path
            for path in {f["file"] for f in findings} & set(before)
            if (before[path].size or 0) <= limit
        }
        old_keys = {_key(f) for f in _find(store, before, known)}
        findings = [f for f in findings if _key(f) not in old_keys]
    return Verdict(findings, unread)


def printable(text: object) -> str:
    """Repository text made safe to print: a file name can hold terminal control codes."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def describe(finding: Mapping[str, Any]) -> str:
    place = printable(finding["file"]) + (f":{finding['line']}" if finding["line"] else "")
    return f"  {finding['rule_id']} [{finding['severity']}] {place}\n      {finding['description']}"


def _say(*lines: str) -> None:
    for line in lines:
        print(line, file=sys.stderr)


def _report(verdict: Verdict, where: str) -> None:
    for finding in verdict.findings:
        _say(describe(finding))
    if verdict.unread:
        _say(f"  Not checked, too large ({where}): {', '.join(map(printable, verdict.unread))}")


def _is_zero(object_id: str) -> bool:
    return not object_id.strip("0")


def _updates(lines: Iterable[str]) -> Iterator[tuple[str, str | None, str]]:
    """``(ref, old, new)`` for each remote branch git is about to record."""
    for line in lines:
        old, new, ref = (line.rstrip("\n").split(" ", 2) + ["", "", ""])[:3]
        # Deletions bring nothing in; "ref:..." values only point one name at another.
        if ref.startswith("refs/remotes/") and not new.startswith("ref:") and not _is_zero(new):
            yield ref, None if _is_zero(old) or old.startswith("ref:") else old, new


def _pushes(lines: Iterable[str], remote: str) -> Iterator[tuple[str, str | None, str]]:
    for line in lines:
        fields = line.split()
        if len(fields) == 4 and not _is_zero(fields[1]):
            yield fields[2], None if _is_zero(fields[3]) else fields[3], fields[1]


def _baseline(store: ObjectStore, old: str | None, remote: str) -> str | None:
    """What to compare with. A new branch is compared with the remote's main branch, so
    a problem already known there is not reported again for every branch."""
    known = store.commit(old) if old else None
    return known or store.commit(f"refs/remotes/{remote}/HEAD")


def _git_dir(settings: Settings) -> Path:
    # With the hook's own environment: during a clone only GIT_DIR says where that is.
    command = [settings.repository.git_executable, "rev-parse", "--absolute-git-dir"]
    status, output = run_program(command, settings.guard.timeout_seconds)
    if status != 0:
        raise RepositoryError("no git directory found")
    return Path(os.fsdecode(output.rstrip(b"\n")))


def run_hook(name: str, arguments: list[str], lines: Iterable[str], settings: Settings) -> int:
    """Called by the installed git hook. Returns EXIT_BLOCKED to make git stop."""
    store = ObjectStore(_git_dir(settings), settings)
    if name in ("post-checkout", "post-merge"):
        return _arrived(store, arguments[0] if name == "post-checkout" else "ORIG_HEAD", settings)
    if name == "pre-push":
        remote = arguments[0]
        updates = [(ref, old, new, remote) for ref, old, new in _pushes(lines, remote)]
    else:
        updates = [(ref, old, new, ref.split("/")[2]) for ref, old, new in _updates(lines)]
    blocked = False
    for ref, old, new, remote in updates:
        # A tag or other object that is no commit carries no files to check.
        commit = store.commit(new)
        if commit is None:
            continue
        base = _baseline(store, old, remote)
        verdict = compare(store, base, commit, settings)
        stop = verdict.blocking(settings)
        short = printable(ref.split("/", 2)[-1])
        if name != "pre-push" and old and _is_main(store, ref, remote) and store.is_rewrite(old, commit):
            _say(
                f"devops-audit guard: WARNING, the history of {short} was replaced (force-push). "
                "Ask who did it if you do not know."
            )
        if verdict.findings:
            _say(f"devops-audit guard: {'BLOCKED' if stop else 'WARNING'}, {short} at {commit}")
        _report(verdict, short)
        if stop:
            blocked = True
            _explain_block(name)
            notify_once(settings, commit, "Malicious code blocked", f"{short}: see the git output.")
    return EXIT_BLOCKED if blocked else 0


def _is_main(store: ObjectStore, ref: str, remote: str) -> bool:
    try:
        return store.git("symbolic-ref", "--quiet", f"refs/remotes/{remote}/HEAD").strip() == ref
    except RepositoryError:
        return False


def _explain_block(name: str) -> None:
    if name == "pre-push":
        _say("  Nothing was pushed.")
    else:
        _say("  Your files were not changed. Do not download this another way and open it.")
    _say("  False alarm? Check the files above, then repeat with DEVOPS_AUDIT_GUARD=off before the command.")


def _arrived(store: ObjectStore, old: str, settings: Settings) -> int:
    """Files are already written, so this can only warn."""
    head = store.commit("HEAD")
    if head is None:
        return 0
    verdict = compare(store, None if _is_zero(old) else store.commit(old), head, settings)
    if verdict.findings:
        _say("devops-audit guard: WARNING, these files are now in your folder:")
        _report(verdict, "HEAD")
        if verdict.blocking(settings):
            _say("  Do not open the folder in an editor, install packages or run anything in it.")
            notify_once(settings, head, "Malicious code in a repository", "Do not open the folder; see the git output.")
    return 0


def check(path: Path, base: str | None, head: str, settings: Settings) -> int:
    """``guard check``: the same comparison for a pull request, used by the GitHub Action."""
    git_dir = path / ".git" if (path / ".git").is_dir() else path
    store = ObjectStore(git_dir.resolve(), settings)
    new = store.commit(head)
    if new is None:
        raise RepositoryError(f"Commit not found: {head}")
    old = None
    if base and not _is_zero(base):
        old = store.commit(base)
        if old is None:
            raise RepositoryError(f"Commit not found: {base}")
    verdict = compare(store, old, new, settings)
    _report(verdict, head)
    if verdict.blocking(settings):
        _say(f"BLOCKED: {new} adds what looks like malicious code. Do not check it out and open it.")
        return EXIT_BLOCKED
    _say(f"No blocking malware pattern is added by {new}. The rules cover known patterns only.")
    return 0
