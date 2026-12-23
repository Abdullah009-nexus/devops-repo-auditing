"""``devops-audit scan | baseline | verify | rules | guard``: the local commands, with no model and no API key.

Exit codes: 0 completed, 1 the command failed, 2 bad input, 3 the guard found malicious code.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from auditor import guard, guard_install, watch
from auditor.redaction import redact_secrets
from auditor.ignore import IGNORE_FILE, to_baseline
from auditor.render import branches_to_markdown, to_comment, to_markdown, to_sarif
from auditor.rules import load_catalog
from auditor.scan import open_repository, read_ignores, scan, scan_branches, scan_changes, verify
from auditor.settings import ConfigError, Settings, load_settings
from tools import RepositoryError

COMMANDS = ("scan", "baseline", "verify", "rules", "guard")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devops-audit", description="Audit a local repository without running its code."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    target = argparse.ArgumentParser(add_help=False)
    target.add_argument("--branch", help="scan this branch or commit without checking it out")
    output = argparse.ArgumentParser(add_help=False)
    output.add_argument("--output", type=Path, help="write here instead of standard output")

    scan_parser = commands.add_parser("scan", parents=[target, output], help="run the built-in checks")
    scan_parser.add_argument("path", nargs="?", type=Path, default=Path("."))
    scan_parser.add_argument("--format", choices=("markdown", "json", "sarif", "comment"), default="markdown")
    scan_parser.add_argument("--no-ignores", action="store_true", help=f"report what {IGNORE_FILE} accepts too")
    scope = scan_parser.add_mutually_exclusive_group()
    scope.add_argument("--changed-from", metavar="REF", help="only problems added since REF")
    scope.add_argument("--all-branches", action="store_true", help="malware and secret rules on every branch")
    baseline_parser = commands.add_parser(
        "baseline", parents=[target, output], help=f"print {IGNORE_FILE} entries that accept today's findings"
    )
    baseline_parser.add_argument("path", nargs="?", type=Path, default=Path("."))
    baseline_parser.add_argument("--reason", required=True, help="why they are accepted for now")
    verify_parser = commands.add_parser("verify", parents=[target, output], help="check proposed findings")
    verify_parser.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    verify_parser.add_argument("candidates", help="JSON file with a list of findings, or - for stdin")
    verify_parser.add_argument("--path", type=Path, default=Path("."), help="repository to check against")
    commands.add_parser("rules", help="list the rule catalog")
    _add_guard(commands.add_parser("guard", help="check code automatically on clone, pull, push and merge"))
    return parser


def _add_guard(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="action", required=True)
    install = actions.add_parser("install", help="turn on the git guard and the daily watch")
    install.add_argument("--no-watch", action="store_true", help="install the git guard only")
    actions.add_parser("uninstall", help="turn both off")
    actions.add_parser("status", help="what is on, and the last watch report")
    watcher = actions.add_parser("watch", help="check all your GitHub repositories now")
    watcher.add_argument("--repo", action="append", help="only this repository; may be repeated")
    checker = actions.add_parser("check", help="check what one commit adds to another")
    checker.add_argument("--path", type=Path, default=Path("."))
    checker.add_argument("--base", help="commit to compare with; without it, everything counts as new")
    checker.add_argument("--head", default="HEAD")
    hook = actions.add_parser("hook", help="called by the installed git hooks")
    hook.add_argument("name")
    hook.add_argument("arguments", nargs=argparse.REMAINDER)


def _guard(args: argparse.Namespace, settings: Settings) -> int:
    if args.action == "install":
        return guard_install.install(settings, schedule=not args.no_watch)
    if args.action == "uninstall":
        return guard_install.uninstall(settings)
    if args.action == "status":
        return guard_install.status(settings)
    if args.action == "watch":
        return watch.watch(settings, args.repo)
    if args.action == "check":
        return guard.check(args.path, args.base, args.head, settings)
    return guard.run_hook(args.name, args.arguments, sys.stdin, settings)


def _candidates(source: str) -> list:
    # utf-8-sig, because PowerShell puts a byte order mark in front of the files it writes.
    text = sys.stdin.read() if source == "-" else Path(source).read_text(encoding="utf-8-sig")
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
        if args.command == "scan" and args.all_branches and (args.branch or args.format in ("sarif", "comment")):
            raise ValueError("--all-branches takes no --branch and writes markdown or json only.")
        candidates = _candidates(args.candidates) if args.command == "verify" else None
    except (ConfigError, OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.command == "guard":
        try:
            return _guard(args, settings)
        except (RepositoryError, OSError) as exc:
            print(f"Error: {redact_secrets(str(exc))}", file=sys.stderr)
            return 1
    try:
        text = _run(args, settings, candidates)
        if args.output is None:
            sys.stdout.write(text)
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
    except (RepositoryError, OSError) as exc:
        print(f"Error: {redact_secrets(str(exc))}", file=sys.stderr)
        return 1
    return 0


def _run(args: argparse.Namespace, settings: Settings, candidates: list | None) -> str:
    """The text a scan, baseline or verify prints."""
    with open_repository(args.path, settings, args.branch) as repository:
        files = sorted(repository.source.files)
        if args.command == "verify":
            report = verify(repository, settings, candidates or [])
        elif args.command == "baseline":
            # An empty list, not None: nothing is dropped behind a limit.
            report = scan(repository, settings, ignores=read_ignores(repository))
            return to_baseline(report, args.reason)
        elif args.all_branches:
            report = scan_branches(repository, settings, not args.no_ignores)
            return branches_to_markdown(report) if args.format == "markdown" else json.dumps(report, indent=2) + "\n"
        elif args.changed_from:
            report = scan_changes(repository, settings, args.changed_from, not args.no_ignores)
        else:
            report = scan(repository, settings, ignores=None if args.no_ignores else read_ignores(repository))
    if args.format == "markdown":
        return to_markdown(report)
    if args.format == "comment":
        return to_comment(report, settings.guard.max_comment_chars)
    data = report if args.format == "json" else to_sarif(report, files)
    return json.dumps(data, indent=2) + "\n"
