"""Checks that the place a finding cites actually shows what the finding claims.

A quote proves that a line exists, not that it breaks the rule: ``checkout@v4`` can
be quoted word for word in support of "unpinned action". Here the line is held
against the rule's detector and the ``[support.*]`` patterns in ``config/rules.toml``.
"""

from __future__ import annotations

import re
from typing import Any

from auditor.checks import AUDIT_RULE_IDS, audit_inspected_files, credential_doubt
from auditor.rules import get_rule, load_support
from auditor.verdict import REJECTED, UNVERIFIED, VERIFIED, Verdict


def _detector_hits(repository: Any, rule_id: str, path: str, paths: list[str]) -> list[dict[str, Any]]:
    files = repository.inspected_files()
    content = {path: files[path]} if path in files else {}
    findings = audit_inspected_files(content, paths, [rule_id])["findings"]
    return [finding for finding in findings if finding["file"] == path]  # type: ignore[index, union-attr]


def _squash(text: str) -> str:
    return " ".join(text.split())


def check_support(
    repository: Any, rule_id: str, path: str, line: int | None, quote: str | None, radius: int
) -> Verdict:
    # Already matched verbatim against the detector's output by the caller.
    if rule_id in AUDIT_RULE_IDS:
        content = repository.inspected_files().get(path)
        if rule_id == "SEC-001" and line is not None and content is not None:
            doubt = credential_doubt(path, content, line)
            if doubt:
                return Verdict(UNVERIFIED, doubt)
        return Verdict(VERIFIED)
    rule = get_rule(rule_id)
    patterns = load_support().get(rule_id, {})
    hits = []
    if rule.detector:
        paths = sorted(repository.source.files) if patterns.get("needs_tree") else [path]
        hits = _detector_hits(repository, rule_id, path, paths)
    only = patterns.get("detector_only", False)
    for hit in hits:
        if hit["line"] == line or hit["line"] is None:
            # A detector-only rule may sit on an enormous line; keep its shortened form.
            return Verdict(VERIFIED, evidence=hit["evidence"] if only else None)
    if only:
        where = f" It was found at line {hits[0]['line']}." if hits else ""
        return Verdict(REJECTED, f"the {rule_id} detector finds nothing on that line of {path}.{where}")
    if line is None:
        if "require" in patterns:
            return Verdict(REJECTED, f"{rule_id} is about a particular line; give its number.")
        return Verdict(UNVERIFIED, f"no check can decide {rule_id} for a whole file.")

    # The quote may be the decisive line while `line` points at its neighbour, for
    # example a run: line and the continue-on-error under it. Move to the proof.
    quoted = _squash(quote or "")
    nearby = sorted(
        (abs(hit["line"] - line), hit["line"] < line, hit["line"])
        for hit in hits
        if hit["line"] is not None and abs(hit["line"] - line) <= radius
    )
    for _, _, number in nearby:
        text = _squash(" ".join(repository.redacted_window(path, number, number)))
        if quoted and (quoted in text or text in quoted):
            return Verdict(VERIFIED, line=number)

    cited = "\n".join(repository.redacted_window(path, line, line + 1))
    if "require" in patterns and re.search(patterns["require"], cited) is None:
        where = f" The proof seems to be at line {nearby[0][2]}." if nearby else ""
        return Verdict(REJECTED, f"line {line} of {path} does not show {rule_id}: {rule.title}.{where}")
    if "proof" in patterns and re.search(patterns["proof"], cited) is not None:
        return Verdict(VERIFIED)
    return Verdict(UNVERIFIED, f"no check could confirm {rule_id} on line {line}.")
