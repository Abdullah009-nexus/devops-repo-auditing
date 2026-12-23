"""Markdown for people and SARIF for code-scanning tools, from a detailed report.

Paths and evidence come from the scanned repository and are untrusted: they are kept
from starting headings, closing code blocks or otherwise posing as part of the report.
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from auditor.ignore import IGNORE_FILE
from auditor.rules import get_rule
from auditor.schema import SEVERITIES

# Finds the earlier comment again, so a pull request has one comment and not one per push.
COMMENT_MARKER = "<!-- devops-audit -->"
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


def _ignored(report: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if report.get("ignored"):
        lines += ["", f"## Ignored by {IGNORE_FILE} ({len(report['ignored'])})", ""]
        for item in report["ignored"]:
            where = _inline(item["file"] or "whole repository")
            lines.append(f"- {item['rule_id']} `{where}` Reason: {_inline(item['ignore_reason'])}")
    # When only additions are listed, most entries match nothing, which says nothing.
    if report.get("unused_ignores") and not report.get("compared_with"):
        lines += ["", f"Entries in {IGNORE_FILE} that match nothing and can be deleted:", ""]
        for entry in report["unused_ignores"]:
            lines.append(f"- {entry['rule']} `{_inline(entry['file'] or 'any file')}`")
    return lines


def to_comment(report: dict[str, Any], limit: int) -> str:
    """A pull request comment of at most ``limit`` characters, without the coverage details."""
    # Only what was proven: a comment on every pull request has to be worth reading.
    ordered = sorted(
        (v for v in report["violations"] if v["status"] == "verified"),
        key=lambda v: SEVERITIES.index(v["severity"]),
    )
    doubtful = len(report["violations"]) - len(ordered)
    if not ordered:
        return f"{COMMENT_MARKER}\n### DevOps audit: no new problems\n\nThe problems reported here before are gone.\n"
    count = f"{len(ordered)} new problem{'s' if len(ordered) != 1 else ''}"
    text = f"{COMMENT_MARKER}\n### DevOps audit: {count} in this pull request\n\n"
    footer = (
        (f"\nAlso {doubtful} unverified; run `devops-audit scan --changed-from` to see them.\n" if doubtful else "")
        + "\nOnly problems this change adds are listed. To accept one, add it with a reason to "
        f"`{IGNORE_FILE}` on the target branch.\n"
    )
    for shown, item in enumerate(ordered):
        entry = "\n".join(_entry(item)) + "\n"
        rest = f"\n{len(ordered) - shown} more not shown.\n"
        if len(text) + len(entry) + len(rest) + len(footer) > limit:
            return text + rest + footer
        text += entry
    return text + footer


def branches_to_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# DevOps audit, all branches",
        "",
        f"- Folder: `{_inline(report['repository'])}`",
        "- Rules: malware and secrets only",
    ]
    clean = []
    for result in report["results"]:
        names = ", ".join(f"`{_inline(name)}`" for name in result["branches"])
        coverage = result["coverage"]
        if coverage["listing_truncated"] or coverage["files_too_large"]:
            names += " (partly checked)"
        if not result["violations"]:
            clean.append(names)
            continue
        lines += ["", f"## {names} at `{result['commit_sha'][:12]}`", ""]
        for item in sorted(result["violations"], key=lambda v: SEVERITIES.index(v["severity"])):
            lines += _entry(item)
    lines += ["", f"Nothing found on: {', '.join(clean) or 'no branch'}"]
    ignored = sum(len(result.get("ignored", [])) for result in report["results"])
    if ignored:
        lines.append(f"Findings ignored by {IGNORE_FILE}, counted per branch: {ignored}")
    return "\n".join(lines) + "\n"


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
    if report.get("compared_with"):
        lines.append(f"- Only problems added since commit `{report['compared_with'][:12]}` are listed")
    ordered = sorted(report["violations"], key=lambda v: SEVERITIES.index(v["severity"]))
    for status, title in (("verified", "Verified"), ("unverified", "Unverified")):
        found = [v for v in ordered if v["status"] == status]
        lines += ["", f"## {title} ({len(found)})", ""]
        for item in found:
            lines += _entry(item)
        if not found:
            lines.append("None.")
    lines += _ignored(report)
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
