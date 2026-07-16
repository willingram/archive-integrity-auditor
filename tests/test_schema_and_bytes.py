from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import make_generic_archive, manifest_record, write_json, write_jsonl

from archive_integrity_auditor.engine import HardInputError, audit_archive
from archive_integrity_auditor.policies import Policy


def codes(state: object) -> list[str]:
    return [finding.code for finding in state.findings]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("line", "expected"),
    [("\n", "jsonl.blank"), ("{broken\n", "jsonl.malformed"), ("[]\n", "jsonl.non-object")],
)
def test_jsonl_defects_are_findings(tmp_path: Path, line: str, expected: str) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive")
    (archive / "manifest.jsonl").write_text(line, encoding="utf-8")
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert expected in codes(state)


def test_duplicate_ids_are_not_overwritten(tmp_path: Path) -> None:
    archive, record = make_generic_archive(tmp_path / "archive")
    second = json.loads(json.dumps(record))
    second["file"]["path"] = "documents/second.bin"
    write_jsonl(archive / "manifest.jsonl", [record, second])
    (archive / "documents" / "second.bin").write_bytes(b"example bytes\n")
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert len(state.records) == 2
    assert "manifest.duplicate-record-id" in codes(state)


def test_missing_size_and_hash_mismatch_survive_summary(tmp_path: Path) -> None:
    archive, record = make_generic_archive(tmp_path / "archive")
    target = archive / record["file"]["path"]
    target.write_bytes(b"changed bytes!\n")
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert {"file.size-mismatch", "file.hash-mismatch"} <= set(codes(state))
    assert state.retained_bytes == len(b"changed bytes!\n")
    assert state.files_examined == 1


def test_missing_file_not_restat_in_summary(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive", create_file=False)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert codes(state).count("file.missing") == 1
    assert state.retained_bytes == 0
    assert state.retained_byte_exclusions == 1


def test_null_missing_and_extra_fields_are_distinct(tmp_path: Path) -> None:
    archive, record = make_generic_archive(tmp_path / "archive")
    del record["source"]["entity_name_override"]
    record["unexpected"] = None
    write_jsonl(archive / "manifest.jsonl", [record])
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    messages = [finding.message for finding in state.findings if finding.code == "schema.manifest-invalid"]
    assert any("required property" in message for message in messages)
    assert any("Additional properties" in message for message in messages)


def test_unknown_major_version_is_hard_input(tmp_path: Path) -> None:
    archive, record = make_generic_archive(tmp_path / "archive")
    record["schema_version"] = "9.0"
    write_jsonl(archive / "manifest.jsonl", [record])
    with pytest.raises(HardInputError):
        audit_archive(archive, "generic-v2", Policy())


def test_unknown_minor_and_ambiguous_auto_are_hard_input(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive")
    metadata = json.loads((archive / "archive.json").read_text(encoding="utf-8"))
    metadata["format_version"]["minor"] = 1
    write_json(archive / "archive.json", metadata)
    with pytest.raises(HardInputError):
        audit_archive(archive, "auto", Policy())
    metadata["format_version"]["minor"] = 0
    write_json(archive / "archive.json", metadata)
    write_jsonl(archive / "filing-history-leftover.jsonl", [])
    with pytest.raises(HardInputError):
        audit_archive(archive, "auto", Policy())


def test_invalid_run_record_is_structured_finding(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive")
    write_json(archive / "runs" / "bad.json", {"schema_version": "2.0"})
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert "schema.run-invalid" in codes(state)


def test_custom_declared_content_root_is_used(tmp_path: Path) -> None:
    content = b"payload"
    record = manifest_record(content, path="payload/example.bin")
    archive, _ = make_generic_archive(tmp_path / "archive", content=content, record=record, roots=["payload"])
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert not any(code.startswith("inventory.content-root") for code in codes(state))
