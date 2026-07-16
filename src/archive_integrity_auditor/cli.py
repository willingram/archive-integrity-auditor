"""Command-line contract for Archive Integrity Auditor."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .engine import HardInputError, audit_archive
from .policies import ConfigurationError, load_policy
from .profiles import PROFILES
from .reports import (
    build_report,
    human_text,
    json_text,
    minimal_error_report,
    prepare_report_directory,
    utc_now,
    write_reports,
)
from .schema import write_schema

FINDING_HELP: dict[str, tuple[str, str]] = {
    "file.hash-mismatch": ("SHA-256 differs from the manifest.", "Recover the exact recorded bytes."),
    "file.size-mismatch": ("Byte count differs from the manifest.", "Recover the exact recorded bytes."),
    "file.missing": ("A manifested retained file is absent.", "Restore it from a trusted copy."),
    "path.escape": ("A resolved path leaves the archive root.", "Use a contained archive-relative path."),
    "path.parent-traversal": (
        "A path contains a parent-traversal segment.",
        "Remove traversal and regenerate metadata.",
    ),
    "path.absolute": ("An absolute or UNC path was supplied.", "Use a normalized archive-relative path."),
    "path.symlink-escape": ("A symlink target leaves the archive root.", "Remove the escaping link."),
    "schema.manifest-invalid": (
        "A manifest record violates its published schema.",
        "Fix the producer contract.",
    ),
    "index.current-cardinality": (
        "An index representation does not match exactly one same-entity current record.",
        "Restore the missing record or resolve duplicate currents.",
    ),
    "version.cycle": ("Successor links form a cycle.", "Reconstruct an acyclic ordered chain."),
    "inventory.orphan-source": (
        "A source-like file has no manifest record.",
        "Recover provenance or review it.",
    ),
    "content.type-mismatch": (
        "Declared and detected types disagree.",
        "Recover the intended representation.",
    ),
    "content.binary-unvalidated": (
        "No structural parser exists for this binary type.",
        "Use a trusted format-specific tool if required.",
    ),
    "legacy.field-absent": (
        "A documented mixed-shape v1 record omits a later-added field.",
        "Record derivations explicitly during migration.",
    ),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aia", description="Audit manifested archives offline and read-only.")
    parser.add_argument("--version", action="version", version=f"archive-integrity-auditor {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser("audit", help="Audit an archive")
    audit.add_argument("archive", type=Path)
    audit.add_argument("--profile", choices=["auto", *PROFILES], default="auto")
    audit.add_argument("--report-dir", type=Path)
    audit.add_argument("--format", choices=["human", "json"], default="human")
    audit.add_argument("--fail-on", choices=["error", "warning"])
    audit.add_argument("--content-validation", choices=["off", "safe", "full"])
    audit.add_argument("--orphan-policy", choices=["error", "warning", "ignore"])
    audit.add_argument("--symlink-policy", choices=["reject", "internal-only"])
    audit.add_argument("--config", type=Path)
    audit.add_argument("--jobs", type=_positive_int)

    explain = subparsers.add_parser("explain", help="Explain a stable finding code")
    explain.add_argument("finding_code")

    profiles = subparsers.add_parser("profiles", help="List supported profiles")
    profiles.add_argument("--json", action="store_true")

    schema = subparsers.add_parser("schema", help="Print or write a published JSON Schema")
    schema.add_argument("--profile", choices=[*PROFILES], default="generic-v2")
    schema.add_argument("--output", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "profiles":
        payload = [
            {
                "name": profile.info.name,
                "description": profile.info.description,
                "archive_versions": list(profile.info.archive_versions),
                "source_specific": profile.info.source_specific,
            }
            for profile in PROFILES.values()
        ]
        print(
            json.dumps(payload, indent=2, sort_keys=True)
            if args.json
            else "\n".join(f"{item['name']}: {item['description']}" for item in payload)
        )
        return 0
    if args.command == "explain":
        detail = FINDING_HELP.get(args.finding_code)
        if detail is None:
            print(f"Unknown finding code: {args.finding_code}", file=sys.stderr)
            return 2
        print(f"{args.finding_code}\n\n{detail[0]}\n\nRemediation: {detail[1]}")
        return 0
    if args.command == "schema":
        kind = "manifest-v2" if args.profile != "companies-house-legacy-v1" else "report"
        try:
            rendered = write_schema(kind, args.output)
        except OSError as exc:
            print(f"aia: schema output failure: {exc}", file=sys.stderr)
            return 3
        if args.output is None:
            print(rendered, end="")
        return 0
    return _run_audit(args)


def _run_audit(args: argparse.Namespace) -> int:
    report_dir: Path | None = None
    started = utc_now()
    try:
        policy = load_policy(
            args.config,
            fail_on=args.fail_on,
            content_validation=args.content_validation,
            orphan_policy=args.orphan_policy,
            symlink_policy=args.symlink_policy,
            jobs=args.jobs,
        )
        if args.report_dir is not None:
            report_dir = prepare_report_directory(args.report_dir)
        state = audit_archive(args.archive, args.profile, policy)
        report = build_report(state, started, utc_now())
        if report_dir is not None:
            write_reports(report_dir, report)
    except (ConfigurationError, HardInputError, OSError) as exc:
        report = minimal_error_report(str(exc), args.profile, 3)
        if args.format == "json":
            print(json_text(report), end="")
        else:
            print(f"aia: hard input failure: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:  # noqa: BLE001 - top-level contract converts unexpected failures
        report = minimal_error_report(f"{type(exc).__name__}: {exc}", args.profile, 4)
        if args.format == "json":
            print(json_text(report), end="")
        else:
            print(f"aia: unexpected internal failure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4
    if args.format == "json":
        print(json_text(report), end="")
    else:
        print(human_text(report), end="")
    return int(report["exit"]["code"])


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def entrypoint() -> None:
    raise SystemExit(main())
