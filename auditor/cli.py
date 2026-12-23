"""``devops-audit scan | verify | rules``: the local commands, with no model and no API key.

Exit codes: 0 completed, 1 the scan failed, 2 bad input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from auditor.redaction import redact_secrets
from auditor.render import to_markdown, to_sarif
from auditor.rules import load_catalog
from auditor.scan import open_repository, scan, verify
from auditor.settings import ConfigError, load_settings
from tools import RepositoryError

COMMANDS = ("scan", "verify", "rules")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devops-audit", description="Audit a local repository without running its code."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    target = argparse.ArgumentParser(add_help=False)
    target.add_argument("--branch", help="scan this branch or commit without checking it out")
    target.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    target.add_argument("--output", type=Path, help="write here instead of standard output")

    scan_parser = commands.add_parser("scan", parents=[target], help="run the built-in checks")
    scan_parser.add_argument("path", nargs="?", type=Path, default=Path("."))
    verify_parser = commands.add_parser("verify", parents=[target], help="check proposed findings")
    verify_parser.add_argument("candidates", help="JSON file with a list of findings, or - for stdin")
    verify_parser.add_argument("--path", type=Path, default=Path("."), help="repository to check against")
    commands.add_parser("rules", help="list the rule catalog")
    return parser


def _candidates(source: str) -> list:
    text = sys.stdin.read() if source == "-" else Path(source).read_text(encoding="utf-8")
    data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("violations")
    if not isinstance(data, list):
        raise ValueError("expected a JSON list of findings, or an object with a violations list.")
    return data


def main(argv: Sequence[str]) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "rules":
            for rule in load_catalog().rules:
                print(f"{rule.id}  {rule.default_severity:8}  {rule.title}")
            return 0
        settings = load_settings()
        candidates = _candidates(args.candidates) if args.command == "verify" else None
    except (ConfigError, OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    try:
        with open_repository(args.path, settings, args.branch) as repository:
            if candidates is None:
                report = scan(repository, settings)
            else:
                report = verify(repository, settings, candidates)
            files = sorted(repository.source.files)
        if args.format == "markdown":
            text = to_markdown(report)
        else:
            data = report if args.format == "json" else to_sarif(report, files)
            text = json.dumps(data, indent=2) + "\n"
        if args.output is None:
            sys.stdout.write(text)
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
    except (RepositoryError, OSError) as exc:
        print(f"Error: {redact_secrets(str(exc))}", file=sys.stderr)
        return 1
    return 0
