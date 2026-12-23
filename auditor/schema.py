"""Constants and the finding record fixed by the assignment's report contract."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


SEVERITIES = ("critical", "high", "medium", "low")
# Version 2 adds each finding's verification status and the commit that was read.
REPORT_VERSIONS = (1, 2)
STATUSES = ("verified", "unverified")
REQUIRED_FIELDS = (
    "rule_id",
    "category",
    "severity",
    "file",
    "line",
    "description",
    "evidence",
    "recommendation",
)
CATEGORIES = (
    "repository_hygiene",
    "dependency_management",
    "code_quality",
    "testing",
    "ci_cd",
    "security",
    "configuration",
    "collaboration",
    "build_release",
)

_CATEGORY_SEPARATORS = re.compile(r"[\s\-_/]+")


def normalize_category(value: str) -> str | None:
    """The canonical category for a spelling such as "CI-CD" or "Build Release", else None."""
    candidate = _CATEGORY_SEPARATORS.sub("_", value.strip().lower()).strip("_")
    return candidate if candidate in CATEGORIES else None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    file: str | None
    line: int | None
    description: str
    evidence: str
    recommendation: str
    # Not part of the version 1 report; see auditor/report.py.
    status: str = "verified"
    reason: str | None = None

    def to_report_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in REQUIRED_FIELDS}

    def to_detailed_dict(self) -> dict[str, Any]:
        refs = []
        if self.file is not None:
            refs.append({"file": self.file, "line": self.line, "quote": self.evidence})
        return {
            **self.to_report_dict(),
            "status": self.status,
            "reason": self.reason,
            "evidence_refs": refs,
        }


# Exit status of a guard check that found something to stop. It is not 1, which is also what
# a crash returns: the git hook blocks on this value only.
EXIT_BLOCKED = 3
