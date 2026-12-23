"""Scanning and claim checking without a model: what ``devops-audit scan`` and ``verify`` run.

Every finding goes through ``FindingStore``, so a local scan and an agent run apply the
same guards and checks.
"""

from __future__ import annotations

import fnmatch
from dataclasses import asdict
from pathlib import Path
from typing import Any

from auditor.checks import audit_inspected_files
from auditor.findings import FindingStore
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
    for item in report["violations"]:
        # A test's password is usually made up, but only a person can tell. Malware
        # rules are not softened: a payload hidden among tests still runs.
        if item["rule_id"].startswith("SEC-") and item["file"] and _is_test_code(item["file"]):
            item.update(status="unverified", reason="in test code, where credentials are usually fake.")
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


def scan(repository: GitHubRepository, settings: Settings) -> dict[str, Any]:
    """Run the detectors on every file and the absence checks on the whole tree."""
    source = repository.source
    contents: dict[str, str] = {}
    unread: list[str] = []
    binary = 0
    for path, size in sorted(source.files.items()):
        if size is not None and size > settings.repository.max_file_bytes:
            unread.append(path)
            continue
        text = repository.peek(path)
        if text is None:
            binary += 1
        else:
            contents[path] = text

    result = audit_inspected_files(contents, sorted(source.files))
    tracked_only = load_scan()["tracked_only_rules"]
    store = FindingStore(repository, settings.agent)
    # Worst first and test code last, so the report limit never drops what matters most.
    hits = sorted(
        result["findings"],  # type: ignore[arg-type]
        key=lambda h: (_is_test_code(h["file"]), SEVERITIES.index(h["severity"]), h["file"]),
    )
    for hit in hits:
        path, line = hit["file"], hit["line"]
        if hit["rule_id"] in tracked_only and path not in source.tracked:  # type: ignore[attr-defined]
            continue
        if path in contents:
            repository.read_file(path, 1, 1)
        quote = _quote(repository, path, line) if line else None
        store.add(_candidate(hit["rule_id"], **{k: hit[k] for k in ("file", "line", "evidence")}, quote=quote))

    for rule_id in load_absence()["rules"]:
        store.add(_candidate(rule_id))

    report = _report(repository, store)
    # An absence check that could not decide is not a finding, and not a pass either.
    undecided = [v["rule_id"] for v in report["violations"] if v["file"] is None and v["status"] != "verified"]
    report["violations"] = [v for v in report["violations"] if v["rule_id"] not in undecided]
    checked = set(load_absence()["rules"]) | {r.id for r in load_catalog().rules if r.detector}
    report["coverage"] = {
        "files_checked": len(contents),
        "rules_checked": sorted(checked - set(undecided)),
        "rules_not_checked": sorted({r.id for r in load_catalog().rules} - (checked - set(undecided))),
        "files_too_large": unread,
        "binary_files_skipped": binary,
        "listing_truncated": source.truncated,
        "finding_limit_reached": len(store.findings) >= settings.agent.max_report_findings,
        "capped_rules": result.get("capped_rules", []),
    }
    return report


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
