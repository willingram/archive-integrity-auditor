from __future__ import annotations

import json
from pathlib import Path

from conftest import make_generic_archive
from jsonschema import Draft202012Validator

from archive_integrity_auditor.cli import main
from archive_integrity_auditor.finding_codes import KNOWN_FINDING_CODES
from archive_integrity_auditor.schema import load_schema


def test_help_and_version(capsys: object) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    output = capsys.readouterr()  # type: ignore[attr-defined]
    assert "archive-integrity-auditor 0.1.0" in output.out


def test_json_stdout_is_one_object_and_reports_validate(tmp_path: Path, capsys: object) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive")
    report_dir = tmp_path / "reports"
    assert (
        main(
            [
                "audit",
                str(archive),
                "--format",
                "json",
                "--content-validation",
                "off",
                "--report-dir",
                str(report_dir),
            ]
        )
        == 0
    )
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    payload = json.loads(captured.out)
    assert captured.err == ""
    assert payload["exit"]["classification"] == "pass"
    Draft202012Validator(load_schema("report")).validate(payload)
    assert (report_dir / "audit-report.json").is_file()
    assert (report_dir / "audit-report.md").is_file()


def test_integrity_failure_still_writes_reports(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive", create_file=False)
    report_dir = tmp_path / "reports"
    assert main(["audit", str(archive), "--content-validation", "off", "--report-dir", str(report_dir)]) == 1
    payload = json.loads((report_dir / "audit-report.json").read_text(encoding="utf-8"))
    assert payload["summary"]["findings_by_code"]["file.missing"] == 1
    assert payload["summary"]["retained_bytes"] == 0


def test_hard_error_json_contract(tmp_path: Path, capsys: object) -> None:
    assert main(["audit", str(tmp_path / "absent"), "--format", "json"]) == 3
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    payload = json.loads(captured.out)
    assert payload["exit"]["code"] == 3
    assert payload["findings"][0]["code"] == "input.hard-failure"


def test_profiles_schema_and_explain(tmp_path: Path, capsys: object) -> None:
    assert main(["profiles", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 3  # type: ignore[attr-defined]
    output = tmp_path / "schema.json"
    assert main(["schema", "--profile", "generic-v2", "--output", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8"))["title"]
    assert main(["explain", "file.hash-mismatch"]) == 0
    assert "Recover" in capsys.readouterr().out  # type: ignore[attr-defined]
    for code in KNOWN_FINDING_CODES:
        assert main(["explain", code]) == 0
        capsys.readouterr()  # type: ignore[attr-defined]


def test_unknown_configuration_key_is_hard_error(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive")
    config = tmp_path / "bad.toml"
    config.write_text("[policy]\njobz = 2\n", encoding="utf-8")
    assert main(["audit", str(archive), "--config", str(config)]) == 3


def test_report_setup_failure_is_hard_error(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive")
    destination = tmp_path / "not-a-directory"
    destination.write_text("occupied", encoding="utf-8")
    assert main(["audit", str(archive), "--report-dir", str(destination)]) == 3
