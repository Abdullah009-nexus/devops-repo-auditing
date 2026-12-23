"""Markdown for people and SARIF for code-scanning tools, from a detailed report.

Paths and evidence come from the scanned repository and are untrusted: they are kept
from starting headings, closing code blocks or otherwise posing as part of the report.
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from auditor.rules import get_rule
from auditor.schema import SEVERITIES

_SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub ranks code-scanning alerts by this score.
_SARIF_SCORES = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}


def _inline(text: str) -> str:
    return " ".join(str(text).split()).replace("`", "'").replace("<", "&lt;")


def _block(text: str) -> list[str]:
    # Indented rather than fenced: no content can end an indented block.
    return ["", *(f"        {line}" for line in text.splitlines()), ""]


def _entry(item: dict[str, Any]) -> list[str]:
    where = "whole repository" if item["file"] is None else _inline(item["file"])
    if item["line"] is not None:
        where += f":{item['line']}"
    lines = [f"- **{item['severity']}** {item['rule_id']} `{where}` {_inline(item['description'])}"]
    if item["status"] != "verified" and item["reason"]:
        lines.append(f"  - Why unverified: {_inline(item['reason'])}")
    if item["file"] is not None and item["line"] is not None:
        lines += _block(item["evidence"])
    lines.append(f"  - Fix: {_inline(item['recommendation'])}")
    return lines


def to_markdown(report: dict[str, Any]) -> str:
    target = report.get("target", {})
    commit = (report.get("commit_sha") or "none")[:12]
    dirty = {True: "yes", False: "no", None: "not applicable"}[target.get("uncommitted_changes")]
    lines = [
        "# DevOps audit",
        "",
        f"- Folder: `{_inline(report['repository'])}`",
        f"- Branch: `{_inline(target.get('branch') or 'none')}`",
        f"- Commit: `{commit}`",
        f"- Uncommitted changes: {dirty}",
    ]
    ordered = sorted(report["violations"], key=lambda v: SEVERITIES.index(v["severity"]))
    for status, title in (("verified", "Verified"), ("unverified", "Unverified")):
        found = [v for v in ordered if v["status"] == status]
        lines += ["", f"## {title} ({len(found)})", ""]
        for item in found:
            lines += _entry(item)
        if not found:
            lines.append("None.")
    if report.get("rejected"):
        lines += ["", f"## Rejected ({len(report['rejected'])})", ""]
        for entry in report["rejected"]:
            candidate = entry["candidate"] if isinstance(entry["candidate"], dict) else {}
            lines.append(
                f"- #{entry['index']} {_inline(candidate.get('rule_id', '?'))}: {_inline(entry['reason'])}"
            )
    coverage = report.get("coverage")
    if coverage:
        lines += [
            "",
            "## Coverage",
            "",
            f"- Files checked: {coverage['files_checked']}; binary files skipped: {coverage['binary_files_skipped']}",
            f"- Rules not checked by this scan: {', '.join(coverage['rules_not_checked'])}",
        ]
        if coverage["files_too_large"]:
            names = ", ".join(_inline(p) for p in coverage["files_too_large"])
            lines.append(f"- Too large to check: {names}")
        for flag, note in (
            ("listing_truncated", "The file listing was cut off; some files were not seen."),
            ("finding_limit_reached", "The finding limit was reached; there may be more."),
        ):
            if coverage[flag]:
                lines.append(f"- {note}")
        if coverage["capped_rules"]:
            lines.append(f"- More hits than are shown for: {', '.join(coverage['capped_rules'])}")
    return "\n".join(lines) + "\n"


def to_sarif(report: dict[str, Any], files: list[str]) -> dict[str, Any]:
    """Verified findings only: a code-scanning alert should be something that was proven."""
    verified = [v for v in report["violations"] if v["status"] == "verified"]
    # A location is required, so a repository-wide finding is pinned to a root file.
    anchor = next((f for f in files if f.casefold().startswith("readme")), files[0] if files else ".")
    rules = {}
    results = []
    for item in verified:
        rule = get_rule(item["rule_id"])
        rules[rule.id] = {
            "id": rule.id,
            "shortDescription": {"text": rule.title},
            "help": {"text": rule.recommendation},
            "properties": {"security-severity": _SARIF_SCORES[rule.default_severity]},
        }
        message = item["description"]
        if item["file"] is None:
            message = f"Repository-wide: {message}. {item['evidence']}"
        results.append(
            {
                "ruleId": rule.id,
                "level": _SARIF_LEVELS[item["severity"]],
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": urllib.parse.quote(item["file"] or anchor)},
                            "region": {"startLine": item["line"] or 1},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "devops-audit", "rules": list(rules.values())}}, "results": results}],
    }
