"""Scanning and claim checking without a model: what ``devops-audit scan`` and ``verify`` run.

Every finding goes through ``FindingStore``, so a local scan and an agent run apply the
same guards and checks.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import sys
from collections import Counter
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any

from auditor.checks import (
    audit_inspected_files,
    content_rule_ids,
    env_file_doubt,
    is_comment_in_code,
    is_inert_sample,
    is_sample_path,
    is_workflow,
)
from auditor.findings import FindingStore
from auditor.ignore import IGNORE_FILE, Ignore, apply_ignores, parse_ignores
from auditor.local import LocalSource
from auditor.report import build_detailed_report
from auditor.rules import get_rule, known_rule, load_absence, load_catalog, load_scan
from auditor.schema import SEVERITIES
from auditor.settings import Settings
from tools import GitHubRepository, RepositoryAddress, RepositoryError


def open_repository(path: Path, settings: Settings, branch: str | None = None) -> GitHubRepository:
    source = LocalSource(path, settings, branch)
    name = source.root.name or "repository"
    # The address only labels the report; nothing is fetched from it.
    repository = GitHubRepository(RepositoryAddress("local", name, str(source.root)), settings, source)
    repository.list_files()
    return repository


def _is_test_code(path: str) -> bool:
    return any(fnmatch.fnmatchcase(path.casefold(), g) for g in load_absence()["test_globs"])


def _report(repository: GitHubRepository, store: FindingStore) -> dict[str, Any]:
    target = repository.source.target  # type: ignore[attr-defined]
    report = build_detailed_report(target.path, store.findings, target.commit_sha)
    softened = tuple(load_scan()["softened_rules"])
    for item in report["violations"]:
        if item["file"] is None:
            continue
        # A test's password is usually made up, but only a person can tell. Malware
        # rules are not softened: a payload hidden among tests still runs.
        text = repository.peek(item["file"])
        doubt = env_file_doubt(item["file"], text) if item["rule_id"] == "SEC-003" and text else None
        if item["rule_id"] == "SEC-002" and text and is_comment_in_code(item["file"], text, item["line"] or 1):
            doubt = "it is in a comment, where values are usually examples."
        if doubt:
            item.update(status="unverified", reason=doubt)
        elif item["rule_id"] == load_scan()["ci_password_rule"] and is_workflow(item["file"]):
            item.update(status="unverified", reason="in a CI workflow, where service passwords are usually throwaway.")
        elif item["rule_id"].startswith(softened):
            if _is_test_code(item["file"]):
                item.update(status="unverified", reason="in test code, where credentials are usually fake.")
            elif is_sample_path(item["file"]):
                item.update(status="unverified", reason="in an example or test data, where values are usually made up.")
        elif is_inert_sample(item, report["violations"]):
            item.update(status="unverified", reason="in test data, and nothing was found that would run it.")
    return {**report, "target": asdict(target)}


def _candidate(rule_id: str, **values: Any) -> dict[str, Any]:
    """A full candidate from the few fields a caller has; the catalog supplies the rest."""
    rule = get_rule(rule_id)
    return {
        "rule_id": rule.id,
        "category": rule.category,
        "severity": rule.default_severity,
        "file": None,
        "line": None,
        "description": rule.title,
        "evidence": rule.title,
        "recommendation": rule.recommendation,
        **values,
    }


def _quote(repository: GitHubRepository, path: str, line: int) -> str | None:
    return "\n".join(repository.redacted_window(path, line, line)) or None


class _Files:
    """What a scan reads from one repository state."""

    def __init__(self, repository: GitHubRepository, settings: Settings) -> None:
        source = repository.source
        limit = settings.repository.max_file_bytes
        source.preload(limit)  # type: ignore[attr-defined]
        self.texts: dict[str, str] = {}
        self.too_large: list[str] = []
        self.binary = 0
        for path, size in sorted(source.files.items()):
            if size is not None and size > limit:
                self.too_large.append(path)
                continue
            text = repository.peek(path)
            if text is None:
                self.binary += 1
            else:
                self.texts[path] = text
        self.paths = sorted(source.files)


# Detector results by (path, text). Branches and base commits share most of their files.
Cache = dict[tuple[str, str], list[dict[str, Any]]]


def _hits(files: _Files, rules: set[str], cache: Cache, unchanged: Mapping[str, str]) -> list[dict[str, Any]]:
    """Every detector hit, without a limit. Files equal in ``unchanged`` are skipped by the
    rules that look at one file alone."""
    everything = sys.maxsize
    single = [rule for rule in content_rule_ids() if rule in rules]
    hits: list[dict[str, Any]] = []
    for path, text in files.texts.items():
        if unchanged.get(path) == text:
            continue
        key = (path, text)
        if key not in cache:
            cache[key] = audit_inspected_files({path: text}, None, single, everything)["findings"]  # type: ignore[assignment]
        hits += cache[key]
    listed = sorted(rules - set(single))
    return hits + audit_inspected_files(files.texts, files.paths, listed, everything)["findings"]  # type: ignore[operator]


def _identity(hit: dict[str, Any]) -> tuple[Any, ...]:
    # Not the line: moving code is not a new problem. A finding without a line is about a
    # path or folder, which its evidence names.
    return hit["rule_id"], hit["file"] if hit["line"] else None, hit["evidence"]


def _added(new: list[dict[str, Any]], old: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``new`` without what ``old`` had; a second copy of an old problem is new."""
    left = Counter(_identity(hit) for hit in old)
    added = []
    for hit in new:
        left[_identity(hit)] -= 1
        if left[_identity(hit)] < 0:
            added.append(hit)
    return added


def _missing(repository: GitHubRepository, settings: Settings) -> set[str]:
    """Absence rules proven for this repository."""
    store = FindingStore(repository, settings.agent)
    for rule_id in load_absence()["rules"]:
        store.add(_candidate(rule_id))
    return {finding.rule_id for finding in store.findings if finding.status == "verified"}


def _limited(hits: list[dict[str, Any]], limit: int) -> tuple[list[dict[str, Any]], list[str]]:
    """At most ``limit`` hits per rule, and the rules that had more."""
    counts: Counter[str] = Counter()
    kept = []
    for hit in hits:
        counts[hit["rule_id"]] += 1
        if counts[hit["rule_id"]] <= limit:
            kept.append(hit)
    return kept, sorted(rule for rule, count in counts.items() if count > limit)


def scan(
    repository: GitHubRepository,
    settings: Settings,
    *,
    base: GitHubRepository | None = None,
    ignores: list[Ignore] | None = None,
    prefixes: tuple[str, ...] | None = None,
    cache: Cache | None = None,
) -> dict[str, Any]:
    """Run the detectors on every file and the absence checks on the whole tree.

    With ``base``, only problems that ``base`` does not have are reported. ``prefixes``
    limits the scan to rules with these ids and leaves out the absence checks.
    """
    source = repository.source
    cache = {} if cache is None else cache
    catalog = load_catalog()
    rules = {r.id for r in catalog.rules if r.detector and (prefixes is None or r.id.startswith(prefixes))}
    files = _Files(repository, settings)
    before = _Files(base, settings) if base is not None else None
    found = _hits(files, rules, cache, before.texts if before else {})
    if before is not None:
        found = _added(found, _hits(before, rules, cache, files.texts))
    # Worst first and test code last, so the report limit never drops what matters most.
    found.sort(key=lambda h: (_is_test_code(h["file"]), SEVERITIES.index(h["severity"]), h["file"]))
    absent = [] if prefixes else list(load_absence()["rules"])
    agent_settings = settings.agent
    capped: list[str] = []
    if base is None and not ignores:
        found, capped = _limited(found, catalog.audit["max_findings_per_rule"])
    else:
        # A limit could push a new problem out of the report behind accepted ones.
        room = max(len(found) + len(absent) + 1, agent_settings.max_report_findings)
        agent_settings = dataclasses.replace(agent_settings, max_report_findings=room)

    tracked_only = load_scan()["tracked_only_rules"]
    store = FindingStore(repository, agent_settings)
    for hit in found:
        path, line = hit["file"], hit["line"]
        if hit["rule_id"] in tracked_only and path not in source.tracked:  # type: ignore[attr-defined]
            continue
        if path in files.texts:
            repository.read_file(path, 1, 1)
        quote = _quote(repository, path, line) if line else None
        store.add(_candidate(hit["rule_id"], **{k: hit[k] for k in ("file", "line", "evidence")}, quote=quote))
    for rule_id in absent:
        store.add(_candidate(rule_id))

    report = _report(repository, store)
    # An absence check that could not decide is not a finding, and not a pass either.
    undecided = [v["rule_id"] for v in report["violations"] if v["file"] is None and v["status"] != "verified"]
    known = _missing(base, settings) if base is not None and absent else set()
    report["violations"] = [
        v
        for v in report["violations"]
        if v["file"] is not None or v["rule_id"] not in known.union(undecided)
    ]
    if base is not None:
        report["compared_with"] = base.source.target.commit_sha  # type: ignore[attr-defined]
    if ignores is not None:
        apply_ignores(report, ignores)
    checked = (set(absent) | rules) - set(undecided)
    report["coverage"] = {
        "files_checked": len(files.texts),
        "rules_checked": sorted(checked),
        "rules_not_checked": sorted({r.id for r in catalog.rules} - checked),
        "files_too_large": files.too_large,
        "binary_files_skipped": files.binary,
        "listing_truncated": source.truncated,
        "finding_limit_reached": len(store.findings) >= agent_settings.max_report_findings,
        "capped_rules": capped,
    }
    return report


def read_ignores(repository: GitHubRepository) -> list[Ignore]:
    if IGNORE_FILE not in repository.source.files:
        return []
    text = repository.peek(IGNORE_FILE)
    if text is None:
        raise RepositoryError(f"{IGNORE_FILE} cannot be read as text.")
    return parse_ignores(text)


def scan_changes(repository: GitHubRepository, settings: Settings, ref: str, use_ignores: bool) -> dict[str, Any]:
    """Only what this state adds since it parted from ``ref``."""
    source = repository.source
    commit = source.common_ancestor(ref)  # type: ignore[attr-defined]
    with open_repository(source.root, settings, commit) as base:  # type: ignore[attr-defined]
        # The accepted list of the base: a change must not be able to excuse itself.
        return scan(repository, settings, base=base, ignores=read_ignores(base) if use_ignores else None)


def scan_branches(repository: GitHubRepository, settings: Settings, use_ignores: bool) -> dict[str, Any]:
    """Malware and secret rules on every local and remote branch."""
    source = repository.source
    ignores = read_ignores(repository) if use_ignores else None
    cache: Cache = {}
    results = []
    for commit, names in source.branches().items():  # type: ignore[attr-defined]
        with open_repository(source.root, settings, commit) as branch:  # type: ignore[attr-defined]
            report = scan(branch, settings, ignores=ignores, prefixes=("MAL-", "SEC-"), cache=cache)
        results.append({"branches": sorted(names), **report})
    return {"repository": str(source.root), "results": results}  # type: ignore[attr-defined]


def verify(repository: GitHubRepository, settings: Settings, candidates: list[Any]) -> dict[str, Any]:
    """Check findings an assistant proposes; each rejection says why."""
    store = FindingStore(repository, settings.agent)
    rejected: list[dict[str, Any]] = []
    for index, item in enumerate(candidates):
        problem = _problem(item)
        if problem is None:
            path, line = item.get("file"), item.get("line")
            if path is not None:
                try:
                    if path in repository.source.files:
                        repository.read_file(path, line or 1, line or 1)
                except RepositoryError as exc:
                    problem = str(exc)
        if problem is None:
            values = {k: item[k] for k in ("file", "line", "severity", "description", "recommendation", "quote") if item.get(k)}
            values["evidence"] = item.get("evidence") or item.get("quote") or get_rule(item["rule_id"]).title
            decision = store.add(_candidate(item["rule_id"], **values))
            problem = None if decision.accepted else decision.reason
        if problem is not None:
            rejected.append({"index": index, "candidate": item, "reason": problem})
    return {**_report(repository, store), "rejected": rejected}


def _problem(item: Any) -> str | None:
    """Shape errors that would otherwise surface as a crash rather than a reason."""
    if not isinstance(item, dict):
        return "each finding must be a JSON object."
    rule_id = item.get("rule_id")
    if not isinstance(rule_id, str) or not known_rule(rule_id):
        return f"rule_id {rule_id!r} is not in the rule catalog; see `devops-audit rules`."
    path, line = item.get("file"), item.get("line")
    if path is not None and not isinstance(path, str):
        return "file must be a string path or null."
    if line is not None and (not isinstance(line, int) or isinstance(line, bool) or line < 1):
        return "line must be a positive integer or null."
    return None
