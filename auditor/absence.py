"""Checks findings that say something is missing against the repository itself.

A model can claim "no tests" after listing the files and overlooking them. Each check
here looks for the thing said to be missing, in the whole listing and, where a name
is not enough, in file contents. Patterns live in ``config/rules.toml`` ``[absence]``.
"""

from __future__ import annotations

import fnmatch
import json
import re
from typing import Any, Iterable

from auditor.checks import is_sample_path
from auditor.rules import load_absence
from auditor.verdict import REJECTED, UNVERIFIED, VERIFIED, Verdict
from tools import RepositoryError


def _matching(paths: Iterable[str], key: str) -> list[str]:
    globs = load_absence()[key]
    return [p for p in paths if any(fnmatch.fnmatchcase(p.casefold(), g) for g in globs)]


def _found(what: str, paths: list[str]) -> Verdict:
    return Verdict(REJECTED, f"not missing: {paths[0]} is {what}; drop this finding.")


def _confirmed(statement: str) -> Verdict:
    return Verdict(VERIFIED, evidence=statement)


def _first_containing(repository: Any, paths: list[str], key: str) -> str | None:
    pattern = re.compile(load_absence()[key])
    for path in paths[: load_absence()["max_files_read"]]:
        text = repository.peek(path)
        if text is not None and pattern.search(text):
            return path
    return None


def _readme(repository: Any, paths: list[str], file: str | None) -> Verdict:
    found = _matching([p for p in paths if "/" not in p], "readme_globs")
    if found:
        return _found("a README", found)
    return _confirmed(f"No README among the root files ({len(paths)} files listed).")


def _gitignore(repository: Any, paths: list[str], file: str | None) -> Verdict:
    if ".gitignore" in paths:
        return _found("a .gitignore", [".gitignore"])
    if any(p.endswith("/.gitignore") for p in paths):
        return Verdict(UNVERIFIED, "only nested .gitignore files exist; their coverage was not checked.")
    return _confirmed(f"No .gitignore among {len(paths)} listed files.")


def _lockfile(repository: Any, paths: list[str], file: str | None) -> Verdict:
    lockfiles = load_absence()["lockfiles"]
    folded = {p.casefold() for p in paths}

    def is_locked(manifest: str) -> bool:
        parts = manifest.casefold().split("/")
        return any(
            "/".join([*parts[:depth], lock]) in folded
            for depth in range(len(parts))
            for lock in lockfiles[parts[-1]]
        )

    manifests = [p for p in paths if p.casefold().rsplit("/", 1)[-1] in lockfiles]
    if file is not None and file in manifests:
        manifests = [file]
    unlocked = [p for p in manifests if not is_locked(p)]
    excused = {p: reason for p in unlocked if (reason := _lockfile_excuse(repository, paths, p))}
    for manifest in unlocked:
        if manifest not in excused:
            return _confirmed(f"No lockfile for {manifest} in its directory or any parent.")
    if excused:
        manifest, reason = next(iter(excused.items()))
        return Verdict(UNVERIFIED, f"no lockfile for {manifest}, but {reason}.")
    if manifests:
        return Verdict(REJECTED, f"not missing: {manifests[0]} already has a lockfile; drop this finding.")
    return Verdict(REJECTED, "no manifest that expects a lockfile is tracked; drop this finding.")


def _lockfile_excuse(repository: Any, paths: list[str], manifest: str) -> str | None:
    """Why the lockfile may be left out on purpose, or None."""
    if is_sample_path(manifest):
        return "it belongs to an example"
    optional = load_absence()["lockfile_optional"]
    folder, _, name = manifest.rpartition("/")
    prefix = f"{folder}/" if folder else ""

    def text(path: str) -> str:
        return (repository.peek(path) if path in repository.source.files else None) or ""

    ignored = {line.strip().lstrip("/").casefold() for p in {prefix + ".gitignore", ".gitignore"} for line in text(p).splitlines()}
    if ignored.intersection(load_absence()["lockfiles"][name.casefold()]):
        return ".gitignore leaves it out on purpose"
    if name.casefold() == "gemfile" and any(
        p.rpartition("/")[0] == folder and fnmatch.fnmatchcase(p, optional["gem_glob"]) for p in paths
    ):
        return "it is a library, whose lockfile its users never see"
    if name.casefold() == "go.mod" and not re.search(optional["go_dependency"], text(manifest)):
        return "it lists no dependencies"
    if name.casefold() == "composer.json":
        try:
            package = json.loads(text(manifest))
        except json.JSONDecodeError:
            return None
        # Composer treats a package without a type as a library.
        if isinstance(package, dict) and "name" in package and package.get("type") != optional["composer_application_type"]:
            return "it is a library, whose lockfile its users never see"
    if name.casefold() == "package.json":
        if re.search(optional["npm_setting"], text(prefix + ".npmrc")):
            return ".npmrc switches it off on purpose"
        try:
            package = json.loads(text(manifest))
        except json.JSONDecodeError:
            package = None
        if isinstance(package, dict) and not package.get("private") and any(
            key in package for key in optional["published_npm_keys"]
        ):
            return "it is a published package, whose lockfile its users never see"
    return None


def _tests(repository: Any, paths: list[str], file: str | None) -> Verdict:
    name_globs = load_absence()["test_name_globs"]
    # Only source files can be tests: a README or data file under tests/ is not one.
    sources = _matching(paths, "source_globs")
    found = _matching(sources, "test_globs") or [
        p for p in sources if any(fnmatch.fnmatchcase(p, g) for g in name_globs)
    ]
    if found:
        return _found("a test file", found)
    if not sources:
        return Verdict(REJECTED, "the repository has no source files to test; drop this finding.")
    inline = _matching(paths, "inline_test_globs")
    tested = _first_containing(repository, inline, "inline_test_pattern")
    if tested:
        return _found("a source file with tests inside it", [tested])
    if len(inline) > load_absence()["max_files_read"]:
        return Verdict(UNVERIFIED, "too many source files to search for tests written inside them.")
    return _confirmed(f"{len(sources)} source files and no test files among {len(paths)} listed.")


def _ci(repository: Any, paths: list[str], file: str | None) -> Verdict:
    found = _matching(paths, "ci_globs")
    if found:
        return _found("a CI configuration", found)
    if not _matching(paths, "source_globs"):
        return Verdict(UNVERIFIED, "there is no source code to build or test.")
    return _confirmed(f"No CI configuration among {len(paths)} listed files.")


def _contribution(repository: Any, paths: list[str], file: str | None) -> Verdict:
    found = _matching(paths, "contribution_globs")
    if found:
        return _found("contribution or review guidance", found)
    needed = load_absence()["min_authors"]
    authors = repository.author_count()
    if authors < needed:
        # A shallow clone or a local folder shows only part of the history.
        return Verdict(UNVERIFIED, f"the history read shows {authors} authors, fewer than {needed}.")
    return _confirmed(f"{authors} authors and no contribution guidance among {len(paths)} listed files.")


def _lint(repository: Any, paths: list[str], file: str | None) -> Verdict:
    found = _matching(paths, "lint_config_globs")
    if found:
        return _found("a lint configuration", found)
    configured = _first_containing(
        repository, _matching(paths, "lint_manifest_globs"), "lint_manifest_pattern"
    ) or _first_containing(
        repository, _matching(paths, "ci_globs") + _matching(paths, "lint_command_globs"), "lint_command_pattern"
    )
    if configured:
        return _found("a file that configures or runs a linter", [configured])
    if not _matching(paths, "source_globs"):
        return Verdict(UNVERIFIED, "there is no source code to check.")
    return _confirmed("No linter configuration in the listing, the manifests or CI.")


_CHECKS = {
    "HYG-001": _readme,
    "HYG-002": _gitignore,
    "DEP-002": _lockfile,
    "QUA-001": _lint,
    "TST-001": _tests,
    "CI-003": _ci,
    "COL-002": _contribution,
}


def check_absence(repository: Any, rule_id: str, file: str | None) -> Verdict:
    """The verdict for a rule listed in ``[absence].rules``; needs a complete listing."""
    paths = sorted({*repository.source.files, *getattr(repository.source, "links", ())})
    if repository.source.truncated:
        return Verdict(UNVERIFIED, "the file listing was truncated, so absence cannot be shown.")
    try:
        return _CHECKS[rule_id](repository, paths, file)
    except (RepositoryError, OSError) as exc:
        # A history request can fail; that leaves the claim open, it does not end the run.
        return Verdict(UNVERIFIED, f"the check could not run: {exc}")
