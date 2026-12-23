"""Accepted findings: ``.devops-audit.toml`` in a repository, each with a reason.

The file belongs to the scanned repository, so it is not trusted to hide things: ignored
findings are still listed with their reason, and malware rules cannot be ignored at all.
"""

from __future__ import annotations

import fnmatch
import glob
import json
import tomllib
from dataclasses import asdict, dataclass
from typing import Any

from auditor.repository import RepositoryError
from auditor.rules import known_rule

IGNORE_FILE = ".devops-audit.toml"
_NEVER_IGNORED = "MAL-"
_KEYS = {"rule", "file", "evidence", "reason"}


@dataclass(frozen=True)
class Ignore:
    rule: str
    reason: str
    # A path or glob; without it the rule is ignored everywhere.
    file: str | None = None
    # The exact evidence, so a second problem in the same file is still reported.
    evidence: str | None = None

    def covers(self, finding: dict[str, Any]) -> bool:
        return (
            finding["rule_id"] == self.rule
            and (self.file is None or fnmatch.fnmatchcase(finding["file"] or "", self.file))
            and (self.evidence is None or finding["evidence"] == self.evidence)
        )


def parse_ignores(text: str) -> list[Ignore]:
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise RepositoryError(f"{IGNORE_FILE} is not valid TOML: {exc}") from exc
    entries = document.pop("ignore", [])
    if document or not isinstance(entries, list):
        raise RepositoryError(f"{IGNORE_FILE} may hold [[ignore]] entries only.")
    return [_entry(number, entry) for number, entry in enumerate(entries, start=1)]


def _entry(number: int, entry: Any) -> Ignore:
    where = f"{IGNORE_FILE}, entry {number}"
    if not isinstance(entry, dict) or set(entry) - _KEYS:
        raise RepositoryError(f"{where}: allowed keys are {', '.join(sorted(_KEYS))}.")
    if any(not isinstance(value, str) or not value.strip() for value in entry.values()):
        raise RepositoryError(f"{where}: every value must be non-empty text.")
    if not entry.get("reason"):
        raise RepositoryError(f"{where}: a reason is required.")
    rule = entry.get("rule", "")
    if not known_rule(rule):
        raise RepositoryError(f"{where}: rule {rule!r} is not in the catalog; see `devops-audit rules`.")
    if rule.startswith(_NEVER_IGNORED):
        raise RepositoryError(f"{where}: malware rules cannot be ignored.")
    return Ignore(**entry)


def apply_ignores(report: dict[str, Any], ignores: list[Ignore]) -> None:
    """Move accepted findings from ``violations`` to ``ignored``; nothing disappears."""
    kept, ignored, used = [], [], set()
    for finding in report["violations"]:
        match = next((entry for entry in ignores if entry.covers(finding)), None)
        if match is None:
            kept.append(finding)
        else:
            used.add(match)
            ignored.append({**finding, "ignore_reason": match.reason})
    report["violations"] = kept
    report["ignored"] = ignored
    # Shown so that entries are deleted once the problem is fixed.
    report["unused_ignores"] = [asdict(entry) for entry in ignores if entry not in used]


def to_baseline(report: dict[str, Any], reason: str) -> str:
    """``[[ignore]]`` entries for every current finding, to start from in an old project."""
    lines = [f"# Findings accepted in {IGNORE_FILE}. Delete an entry to see its finding again."]
    for finding in report["violations"]:
        if finding["rule_id"].startswith(_NEVER_IGNORED):
            continue
        values = {
            "rule": finding["rule_id"],
            # Escaped, because names such as [id].ts would be read as a pattern.
            "file": finding["file"] and glob.escape(finding["file"]),
            "evidence": finding["evidence"] if finding["file"] else None,
            "reason": reason,
        }
        lines += ["", "[[ignore]]", *(f"{key} = {_toml(value)}" for key, value in values.items() if value)]
    return "\n".join(lines) + "\n"


def _toml(text: str) -> str:
    # JSON strings are TOML basic strings, except that TOML also wants DEL escaped.
    return json.dumps(text, ensure_ascii=False).replace("\x7f", "\\u007f")
