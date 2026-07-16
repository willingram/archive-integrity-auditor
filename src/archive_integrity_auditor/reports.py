"""Versioned deterministic JSON, Markdown, and terminal report rendering."""

from __future__ import annotations

import json
import os
from collections import Counter
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import REPORT_SCHEMA_VERSION, __version__
from .models import AuditState, Finding


def utc_now() -> datetime:
    return datetime.now(UTC)


def isoformat(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def exit_classification(state: AuditState) -> tuple[int, str]:
    fail_on = state.policy["fail_on"]
    failing = any(
        finding.severity == "error" or (fail_on == "warning" and finding.severity == "warning") for finding in state.findings
    )
    return (1, "integrity-failure") if failing else (0, "pass")


def build_report(state: AuditState, started: datetime, ended: datetime) -> dict[str, Any]:
    exit_code, classification = exit_classification(state)
    severity_counts = Counter(finding.severity for finding in state.findings)
    code_counts = Counter(finding.code for finding in state.findings)
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "tool": {"name": "archive-integrity-auditor", "version": __version__},
        "archive": {
            "root": state.root,
            "profile": state.profile,
            "schema_version": state.schema_version,
        },
        "policy": state.policy,
        "timing": {
            "started_at": isoformat(started),
            "ended_at": isoformat(ended),
            "elapsed_seconds": round(max(0.0, (ended - started).total_seconds()), 6),
        },
        "summary": {
            "manifest_records": len(state.records),
            "unique_paths_observed": len(state.observations),
            "files_examined": state.files_examined,
            "bytes_examined": state.bytes_examined,
            "retained_bytes": state.retained_bytes,
            "retained_byte_exclusions": state.retained_byte_exclusions,
            "findings_by_severity": {severity: severity_counts.get(severity, 0) for severity in ("error", "warning", "info")},
            "findings_by_code": dict(sorted(code_counts.items())),
            "skipped_validations": dict(sorted(state.skipped.items())),
        },
        "findings": [finding.to_dict() for finding in state.findings],
        "exit": {"code": exit_code, "classification": classification},
    }


def minimal_error_report(message: str, profile: str = "unknown", code: int = 3) -> dict[str, Any]:
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "tool": {"name": "archive-integrity-auditor", "version": __version__},
        "archive": {"root": None, "profile": profile, "schema_version": None},
        "policy": {},
        "timing": {"started_at": None, "ended_at": None, "elapsed_seconds": None},
        "summary": {
            "manifest_records": 0,
            "unique_paths_observed": 0,
            "files_examined": 0,
            "bytes_examined": 0,
            "retained_bytes": 0,
            "retained_byte_exclusions": 0,
            "findings_by_severity": {"error": 1, "warning": 0, "info": 0},
            "findings_by_code": {"input.hard-failure": 1},
            "skipped_validations": {"audit did not safely start": 1},
        },
        "findings": [
            Finding(
                "input.hard-failure",
                "error",
                "Hard input failure",
                message,
                profile=profile,
                remediation="Correct the archive root, manifest, metadata, profile, or report destination and retry.",
            ).to_dict()
        ],
        "exit": {"code": code, "classification": "hard-input-failure" if code == 3 else "internal-failure"},
    }


def json_text(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def markdown_text(report: dict[str, Any]) -> str:
    archive = report["archive"]
    summary = report["summary"]
    lines = [
        "# Archive integrity audit report",
        "",
        f"- Profile: `{archive['profile']}`",
        f"- Archive schema: `{archive['schema_version']}`",
        f"- Result: **{report['exit']['classification']}** (exit {report['exit']['code']})",
        f"- Manifest records: {summary['manifest_records']}",
        f"- Files examined: {summary['files_examined']}",
        f"- Retained bytes (successfully statted unique files): {summary['retained_bytes']}",
        f"- Retained-byte exclusions: {summary['retained_byte_exclusions']}",
        "",
        "## Findings",
        "",
    ]
    findings = report["findings"]
    if not findings:
        lines.append("No findings.")
    for finding in findings:
        location = finding["location"]
        rendered_location = location.get("path") or "archive"
        if location.get("line") is not None:
            rendered_location += f":{location['line']}"
        if location.get("field"):
            rendered_location += f" ({location['field']})"
        lines.extend(
            [
                f"### {finding['severity'].upper()} `{finding['code']}` — {finding['title']}",
                "",
                f"Location: `{rendered_location}`",
                "",
                finding["message"],
                "",
                f"Remediation: {finding['remediation']}",
                "",
            ]
        )
    lines.extend(["## Skipped validations", ""])
    skipped = summary["skipped_validations"]
    if not skipped:
        lines.append("None.")
    else:
        lines.extend(f"- {reason}: {count}" for reason, count in skipped.items())
    return "\n".join(lines).rstrip() + "\n"


def human_text(report: dict[str, Any]) -> str:
    summary = report["summary"]
    counts = summary["findings_by_severity"]
    lines = [
        f"Archive Integrity Auditor: {report['exit']['classification']}",
        f"Profile: {report['archive']['profile']}",
        f"Manifest records: {summary['manifest_records']}",
        f"Files examined: {summary['files_examined']}",
        f"Retained bytes: {summary['retained_bytes']:,} ({summary['retained_byte_exclusions']} excluded)",
        f"Findings: {counts['error']} error, {counts['warning']} warning, {counts['info']} info",
    ]
    for finding in report["findings"]:
        location = finding["location"].get("path") or "archive"
        line = finding["location"].get("line")
        if line:
            location += f":{line}"
        lines.append(f"{finding['severity'].upper()} {finding['code']} [{location}]: {finding['message']}")
    return "\n".join(lines) + "\n"


def prepare_report_directory(path: Path) -> Path:
    try:
        path.mkdir(parents=True, exist_ok=True)
        if not path.is_dir():
            raise OSError("destination is not a directory")
        probe = path / f".aia-write-probe-{os.getpid()}"
        probe.write_bytes(b"")
        probe.unlink()
    except OSError as exc:
        raise OSError(f"Report directory is not writable: {exc}") from exc
    return path


def write_reports(path: Path, report: dict[str, Any]) -> None:
    _atomic_write(path / "audit-report.json", json_text(report))
    _atomic_write(path / "audit-report.md", markdown_text(report))


def _atomic_write(path: Path, text: str) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        temporary.write_text(text, encoding="utf-8", newline="\n")
        os.replace(temporary, path)
    finally:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)
