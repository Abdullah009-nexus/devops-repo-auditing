"""Command-line entry point for the DevOps repository auditing agent.

Exit codes: 0 audit completed (an empty violations array counts), 1 runtime failure,
2 bad input or configuration.
"""

from __future__ import annotations

import sys

# Checked before anything else is imported: older versions fail on tomllib with a traceback.
if sys.version_info < (3, 11):
    print(
        f"Error: Python 3.11 or newer is required; this is {sys.version.split()[0]}.",
        file=sys.stderr,
    )
    raise SystemExit(2)

import argparse
import logging
import tempfile
from pathlib import Path
from typing import Any, Sequence

from auditor import __version__, cli
from auditor.llm_client import LLMClient, LLMError
from auditor.loop import AgentError, AuditAgent
from auditor.redaction import packaged_secret_rules, redact_secrets
from auditor.report import ReportError, validate_report_shape, write_report
from auditor.schema import REPORT_VERSIONS
from auditor.settings import ConfigError, Settings, load_env_file, load_settings
from auditor.trace import Tracer, trace_path
from tools import GitHubRepository, RepositoryAddress, RepositoryError


def run_agent(
    repository: GitHubRepository,
    settings: Settings,
    client: LLMClient,
    tracer: Tracer,
    report_version: int = 1,
) -> dict[str, Any]:
    return AuditAgent(repository, settings, client, tracer).run(report_version)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit a public GitHub repository for evidence-based DevOps issues.",
        epilog="Local use without a model: devops-audit {scan,baseline,verify,rules,guard} --help",
    )
    parser.add_argument("--repo", required=True, help="Public GitHub repository URL")
    parser.add_argument("--output", required=True, help="Path for the JSON report")
    parser.add_argument(
        "--config",
        type=Path,
        help="TOML file overriding the packaged defaults (AUDITOR_* variables still win)",
    )
    parser.add_argument(
        "--trace",
        type=Path,
        help="Write the JSONL run trace here instead of the default logs directory",
    )
    parser.add_argument(
        "--report-version",
        type=int,
        choices=REPORT_VERSIONS,
        default=1,
        help="1 lists verified findings only; 2 adds unverified ones, statuses and the commit",
    )
    parser.add_argument("--version", action="version", version=f"devops-audit {__version__}")
    parser.add_argument("--verbose", action="store_true", help="Log progress to stderr")
    return parser


def _fail(exc: Exception, code: int) -> int:
    print(f"Error: {exc}", file=sys.stderr)
    return code


def _check_output_writable(output: str) -> None:
    """Fail before the audit, not after it, when the report could not be saved."""
    destination = Path(output)
    if destination.is_dir():
        raise OSError(f"Output path {output} is a directory.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    # write_report creates a sibling temp file, so probe the same way.
    with tempfile.TemporaryFile(dir=destination.parent):
        pass


def _log_progress() -> logging.Handler:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger = logging.getLogger("auditor")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return handler


def _audit(args: argparse.Namespace) -> int:
    try:
        env_file = Path(".env")
        if env_file.is_file():
            load_env_file(env_file)
        settings = load_settings(args.config)
        # Loaded up front so a broken rules file is a config error, not a crash mid-run.
        packaged_secret_rules()
        # Built before the clone so a missing key costs nothing.
        client = LLMClient(settings.llm)
        address = RepositoryAddress.parse(args.repo, settings.github)
    except (ConfigError, LLMError, RepositoryError) as exc:
        return _fail(exc, 2)
    try:
        _check_output_writable(args.output)
    except OSError as exc:
        return _fail(exc, 1)
    tracer = Tracer(args.trace or trace_path(settings.trace, address), settings.trace.max_string_chars)
    try:
        # The context manager deletes the temporary clone on every exit path.
        with GitHubRepository(address, settings) as repository:
            report = run_agent(repository, settings, client, tracer, args.report_version)
        validate_report_shape(report)
        write_report(args.output, report)
    except (AgentError, RepositoryError, ReportError, OSError) as exc:
        return _fail(exc, 1)
    except Exception as exc:
        # Anything unforeseen still ends as one useful line instead of a traceback; the
        # message is redacted because exception text can echo request or file content.
        return _fail(RuntimeError(f"unexpected {type(exc).__name__}: {redact_secrets(str(exc))}"), 1)
    print(f"Audit report written to {args.output}")
    return 0


def _use_utf8() -> None:
    """Windows uses an older encoding for piped text, which cannot hold every file name."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors=stream.errors)


def main(argv: Sequence[str] | None = None) -> int:
    if sys.platform == "win32":
        _use_utf8()
    argv = list(sys.argv[1:] if argv is None else argv)
    # The local commands need no model or key; "--repo ..." keeps working unchanged.
    if argv and argv[0] in cli.COMMANDS:
        return cli.main(argv)
    args = build_parser().parse_args(argv)
    handler = _log_progress() if args.verbose else None
    try:
        return _audit(args)
    except KeyboardInterrupt:
        # Leaving the `with` block in _audit has already deleted the temporary clone.
        print("Interrupted. No report was written.", file=sys.stderr)
        return 130
    finally:
        if handler is not None:
            logging.getLogger("auditor").removeHandler(handler)


if __name__ == "__main__":
    raise SystemExit(main())
