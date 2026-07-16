from __future__ import annotations

import json
from pathlib import Path

from conftest import make_generic_archive, manifest_record, stable_digest, write_json, write_jsonl

from archive_integrity_auditor.engine import audit_archive
from archive_integrity_auditor.policies import Policy


def codes(state: object) -> set[str]:
    return {finding.code for finding in state.findings}  # type: ignore[attr-defined]


def test_companies_house_profile_enforces_producer_metadata(copied_producer_fixture: Path) -> None:
    metadata_path = copied_producer_fixture / "archive.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["producer"]["name"] = "substitute-producer"
    metadata["filename_policy"]["id"] = "substitute-policy"
    metadata["content_roots"] = ["documents", "other"]
    write_json(metadata_path, metadata)
    state = audit_archive(copied_producer_fixture, "companies-house-v2", Policy(content_validation="off"))
    violations = [finding for finding in state.findings if finding.code == "schema.archive-invalid"]
    assert {finding.location.field for finding in violations} >= {
        "producer.name",
        "filename_policy.id",
        "content_roots",
    }


def test_companies_house_profile_rejects_manifest_path_outside_documents(copied_producer_fixture: Path) -> None:
    manifest_path = copied_producer_fixture / "manifest.jsonl"
    record = json.loads(manifest_path.read_text(encoding="utf-8"))
    record["file"]["path"] = "other/subdirectory/document.xhtml"
    write_jsonl(manifest_path, [record])
    state = audit_archive(copied_producer_fixture, "companies-house-v2", Policy(content_validation="off"))
    assert "schema.manifest-invalid" in codes(state)


def test_manifest_and_index_stable_ids_are_recomputed(copied_producer_fixture: Path) -> None:
    manifest_path = copied_producer_fixture / "manifest.jsonl"
    record = json.loads(manifest_path.read_text(encoding="utf-8"))
    record["record_id"] = "0" * 64
    write_jsonl(manifest_path, [record])
    index_path = next((copied_producer_fixture / "indexes").iterdir())
    indexes = [json.loads(line) for line in index_path.read_text(encoding="utf-8").splitlines()]
    indexes[0]["index_record_id"] = "0" * 64
    write_jsonl(index_path, indexes)
    state = audit_archive(copied_producer_fixture, "companies-house-v2", Policy(content_validation="off"))
    assert {"manifest.record-id-mismatch", "index.record-id-mismatch"} <= codes(state)


def test_related_representation_ids_are_complete_symmetric_and_not_self_referential(tmp_path: Path) -> None:
    first_content = b"first"
    second_content = b"second"
    first = manifest_record(
        first_content,
        path="documents/first.bin",
        document_key="document-1",
        representation="html",
    )
    second = manifest_record(
        second_content,
        path="documents/second.bin",
        document_key="document-2",
        representation="pdf",
    )
    second["source"]["filing_key"] = first["source"]["filing_key"]
    first_identity = stable_digest("example-source", "entity-1", "document-1", "html")
    second_identity = stable_digest("example-source", "entity-1", "document-2", "pdf")
    first["related_representation_ids"] = [second_identity]
    second["related_representation_ids"] = [first_identity]
    archive, _ = make_generic_archive(tmp_path / "archive", content=first_content, record=first)
    write_jsonl(archive / "manifest.jsonl", [first, second])
    (archive / "documents" / "second.bin").write_bytes(second_content)
    valid = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert not any(code.startswith("manifest.related-representation") for code in codes(valid))

    first["related_representation_ids"] = [first_identity]
    second["related_representation_ids"] = []
    write_jsonl(archive / "manifest.jsonl", [first, second])
    invalid = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert {
        "manifest.related-representation-self",
        "manifest.related-representation-mismatch",
    } <= codes(invalid)


def test_related_representation_cannot_resolve_to_another_filing(tmp_path: Path) -> None:
    first_content = b"first"
    second_content = b"second"
    first = manifest_record(first_content, path="documents/first.bin", document_key="document-1")
    second = manifest_record(second_content, path="documents/second.bin", document_key="document-2")
    second_identity = stable_digest("example-source", "entity-1", "document-2", "binary")
    first["related_representation_ids"] = [second_identity]
    archive, _ = make_generic_archive(tmp_path / "archive", content=first_content, record=first)
    write_jsonl(archive / "manifest.jsonl", [first, second])
    (archive / "documents" / "second.bin").write_bytes(second_content)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert "manifest.related-representation-cross-filing" in codes(state)
