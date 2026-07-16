from __future__ import annotations

import json
from pathlib import Path

from conftest import make_generic_archive, manifest_record, write_jsonl

from archive_integrity_auditor.engine import audit_archive
from archive_integrity_auditor.policies import Policy


def codes(state: object) -> set[str]:
    return {finding.code for finding in state.findings}  # type: ignore[attr-defined]


def two_version_archive(root: Path) -> tuple[Path, dict[str, object], dict[str, object]]:
    old_content = b"old"
    new_content = b"new"
    old = manifest_record(old_content, path="documents/old.bin", status="superseded")
    new = manifest_record(new_content, path="documents/new.bin", predecessor=old["record_id"])
    old["version"]["successor_record_id"] = new["record_id"]
    archive, _ = make_generic_archive(root, content=old_content, record=old)
    write_jsonl(archive / "manifest.jsonl", [old, new])
    (archive / "documents" / "new.bin").write_bytes(new_content)
    return archive, old, new


def test_valid_changed_source_two_version_chain(tmp_path: Path) -> None:
    archive, _, _ = two_version_archive(tmp_path / "archive")
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert not any(code.startswith("version.") for code in codes(state))
    assert "inventory.orphan-source" not in codes(state)


def test_cycle_branch_cross_source_and_multiple_current(tmp_path: Path) -> None:
    archive, old, new = two_version_archive(tmp_path / "archive")
    old["version"]["predecessor_record_id"] = new["record_id"]
    new["version"]["successor_record_id"] = old["record_id"]
    old["version"]["status"] = "current"
    write_jsonl(archive / "manifest.jsonl", [old, new])
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert {"version.cycle", "version.current-cardinality"} <= codes(state)


def test_branching_version_chain_has_specific_code(tmp_path: Path) -> None:
    archive, old, new = two_version_archive(tmp_path / "archive")
    branch = manifest_record(
        b"branch",
        path="documents/branch.bin",
        predecessor=old["record_id"],
    )
    write_jsonl(archive / "manifest.jsonl", [old, new, branch])
    (archive / "documents" / "branch.bin").write_bytes(b"branch")
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert "version.branch" in codes(state)


def test_missing_and_cross_identity_links(tmp_path: Path) -> None:
    content = b"one"
    first = manifest_record(
        content,
        status="superseded",
        successor="f" * 64,
    )
    archive, _ = make_generic_archive(tmp_path / "archive", content=content, record=first)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert "version.link-missing" in codes(state)

    other = manifest_record(b"two", path="documents/two.bin", entity="other", document_key="other")
    first["version"]["successor_record_id"] = other["record_id"]
    other["version"]["predecessor_record_id"] = first["record_id"]
    write_jsonl(archive / "manifest.jsonl", [first, other])
    (archive / "documents" / "two.bin").write_bytes(b"two")
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert "version.cross-identity-link" in codes(state)


def test_producer_contract_fixture_passes(producer_fixture: Path) -> None:
    state = audit_archive(producer_fixture, "companies-house-v2", Policy(content_validation="safe"))
    assert state.findings == []


def test_controlled_byte_mutation_has_only_hash_primary(copied_producer_fixture: Path) -> None:
    target = next((copied_producer_fixture / "documents").iterdir())
    data = target.read_bytes()
    target.write_bytes(data.replace(b"Small", b"small", 1))
    state = audit_archive(copied_producer_fixture, "companies-house-v2", Policy(content_validation="safe"))
    assert codes(state) == {"file.hash-mismatch"}


def test_same_url_wrong_company_does_not_satisfy_index(copied_producer_fixture: Path) -> None:
    manifest_path = copied_producer_fixture / "manifest.jsonl"
    record = json.loads(manifest_path.read_text(encoding="utf-8"))
    record["source"]["entity_id"] = "99999999"
    write_jsonl(manifest_path, [record])
    state = audit_archive(copied_producer_fixture, "companies-house-v2", Policy(content_validation="off"))
    assert "index.current-cardinality" in codes(state)
    assert "index.manifest-current-absent" in codes(state)
    assert "index.missing-entity-index" in codes(state)


def test_index_metadata_drift_is_warning(copied_producer_fixture: Path) -> None:
    index_path = next((copied_producer_fixture / "indexes").iterdir())
    lines = [json.loads(line) for line in index_path.read_text(encoding="utf-8").splitlines()]
    lines[0]["description"] = "Source wording changed"
    write_jsonl(index_path, lines)
    state = audit_archive(copied_producer_fixture, "companies-house-v2", Policy(content_validation="off"))
    assert codes(state) == {"index.metadata-drift"}
    assert state.findings[0].severity == "warning"


def test_companies_house_requires_https_and_chronological_index(copied_producer_fixture: Path) -> None:
    manifest_path = copied_producer_fixture / "manifest.jsonl"
    record = json.loads(manifest_path.read_text(encoding="utf-8"))
    record["source"]["final_url"] = "http://fixture.invalid/document"
    write_jsonl(manifest_path, [record])
    index_path = next((copied_producer_fixture / "indexes").iterdir())
    lines = [json.loads(line) for line in index_path.read_text(encoding="utf-8").splitlines()]
    lines.reverse()
    write_jsonl(index_path, lines)
    state = audit_archive(copied_producer_fixture, "companies-house-v2", Policy(content_validation="off"))
    assert {"schema.url-invalid", "index.order-invalid"} <= codes(state)
