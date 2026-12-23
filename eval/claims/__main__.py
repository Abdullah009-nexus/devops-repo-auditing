"""Sends labelled claims through ``FindingStore`` and scores its verdicts. No LLM, no network.

``dev.json`` guides the work on the checks. ``heldout.json`` covers other ecosystems and is
scored separately, so a check tuned to the examples it was written against shows up as a gap.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from auditor.checks import AUDIT_RULE_IDS
from auditor.findings import FindingStore
from auditor.rules import get_rule
from auditor.settings import load_settings
from tools import GitHubRepository, RepositoryAddress

LABELS_DIR = Path(__file__).parent
SPLITS = ("dev", "heldout")
VERIFIED, UNVERIFIED, REJECTED = "verified", "unverified", "rejected"


class MemorySource:
    """A repository held in memory, so labels can include files a .gitignore would drop."""

    backend = "memory"
    default_branch = "main"
    metadata = None
    fallback_reason = None
    cleanup_note = None
    truncated = False

    def __init__(self, files: dict[str, list[str]], authors: Sequence[str]) -> None:
        self._contents = {path: "\n".join(lines) + "\n" for path, lines in files.items()}
        self._authors = authors
        self.files = {path: len(text) for path, text in self._contents.items()}

    def read_bytes(self, path: str, limit: int) -> bytes:
        return self._contents[path].encode("utf-8")[:limit]

    def commits(self, max_commits: int, path: str | None = None) -> list[dict[str, Any]]:
        return [
            {"sha": "0" * 40, "date": "2026-01-01", "author": name, "message": "x", "files": []}
            for name in self._authors
        ][:max_commits]

    def close(self) -> None:
        """Nothing to release."""


@dataclass
class Tally:
    """Verdict counts for the claims that hold and for those that do not."""

    true: dict[str, int] = field(default_factory=lambda: dict.fromkeys((VERIFIED, UNVERIFIED, REJECTED), 0))
    false: dict[str, int] = field(default_factory=lambda: dict.fromkeys((VERIFIED, UNVERIFIED, REJECTED), 0))
    surprises: list[str] = field(default_factory=list)

    def add(self, claim: dict[str, Any], verdict: str, reason: str | None) -> None:
        (self.true if claim["holds"] else self.false)[verdict] += 1
        # "unverified" is an honest answer either way; the other two mismatches are errors.
        if verdict == (REJECTED if claim["holds"] else VERIFIED):
            self.surprises.append(
                f"{claim['id']} {claim['rule']} {verdict}: {claim['why']}" + (f" [{reason}]" if reason else "")
            )

    @property
    def false_blocked(self) -> float:
        return 1 - self.false[VERIFIED] / sum(self.false.values())

    @property
    def true_rejected(self) -> float:
        return self.true[REJECTED] / sum(self.true.values())

    @property
    def true_verified(self) -> float:
        return self.true[VERIFIED] / sum(self.true.values())


def load_split(name: str) -> dict[str, Any]:
    return json.loads((LABELS_DIR / f"{name}.json").read_text(encoding="utf-8"))


def _line_of(files: dict[str, list[str]], claim: dict[str, Any]) -> int | None:
    """Labels name the text they cite; a unique match gives its line number."""
    if "at" not in claim:
        return None
    lines = files[claim["file"]]
    found = [number for number, line in enumerate(lines, start=1) if claim["at"] in line]
    if len(found) != 1:
        raise ValueError(f"{claim['id']}: {claim['at']!r} matches {len(found)} lines of {claim['file']}.")
    return found[0]


def judge(repo: dict[str, Any], claim: dict[str, Any]) -> tuple[str, str | None]:
    """The validator's verdict once the whole repository has been listed and read."""
    settings = load_settings()
    address = RepositoryAddress.parse("https://github.com/eval/claims", settings.github)
    repository = GitHubRepository(address, settings, MemorySource(repo["files"], repo["authors"]))
    repository.list_files()
    repository.git_log()
    for path in repo["files"]:
        repository.read_file(path)
    rule = get_rule(claim["rule"])
    line = _line_of(repo["files"], claim)
    shown = repository.redacted_window(claim["file"], line, line)[0] if line else None
    evidence = claim.get("evidence") or claim.get("quote") or shown or rule.title
    if rule.id in AUDIT_RULE_IDS:
        raise ValueError(f"{claim['id']}: {rule.id} is matched verbatim already; label another rule.")
    decision = FindingStore(repository, settings.agent, {}).add(
        {
            "rule_id": rule.id,
            "category": rule.category,
            "severity": rule.default_severity,
            "file": claim.get("file"),
            "line": line,
            "description": rule.title,
            "evidence": evidence,
            "recommendation": rule.recommendation,
            "quote": claim.get("quote", shown),
        }
    )
    if not decision.accepted:
        return REJECTED, decision.reason
    return getattr(decision.finding, "status", VERIFIED), getattr(decision.finding, "reason", None)


def score_split(name: str) -> Tally:
    data = load_split(name)
    tally = Tally()
    for claim in data["claims"]:
        verdict, reason = judge(data["repos"][claim["repo"]], claim)
        tally.add(claim, verdict, reason)
    return tally


def format_tally(name: str, tally: Tally) -> str:
    lines = [f"{name}: {sum(tally.true.values())} true claims, {sum(tally.false.values())} false claims"]
    for label, counts in (("true ", tally.true), ("false", tally.false)):
        lines.append(f"  {label} " + "  ".join(f"{verdict} {counts[verdict]}" for verdict in counts))
    lines.append(
        f"  false claims kept out of 'verified' {tally.false_blocked:.0%}, "
        f"true claims rejected {tally.true_rejected:.0%}, true claims verified {tally.true_verified:.0%}"
    )
    lines += [f"  WRONG {text}" for text in tally.surprises]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.claims", description=__doc__)
    parser.add_argument("--split", choices=SPLITS, action="append", help="only this split; repeatable")
    args = parser.parse_args(argv)
    for name in args.split or SPLITS:
        print(format_tally(name, score_split(name)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
