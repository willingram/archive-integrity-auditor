from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from conftest import make_generic_archive, manifest_record, write_jsonl
from pypdf import PdfWriter

from archive_integrity_auditor.cli import main
from archive_integrity_auditor.engine import audit_archive
from archive_integrity_auditor.policies import Policy
from archive_integrity_auditor.validators.pdf import _bounded_page_count


def codes(state: object) -> set[str]:
    return {finding.code for finding in state.findings}  # type: ignore[attr-defined]


def test_valid_pdf_and_page_count_mismatch(tmp_path: Path) -> None:
    pdf = tmp_path / "source.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    with pdf.open("wb") as handle:
        writer.write(handle)
    content = pdf.read_bytes()
    record = manifest_record(content, path="documents/example.pdf", media_type="application/pdf")
    record["file"]["page_count"] = 2
    archive, _ = make_generic_archive(tmp_path / "archive", content=content, record=record)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert "content.pdf-page-count-mismatch" in codes(state)
    record["file"]["page_count"] = 1
    write_jsonl(archive / "manifest.jsonl", [record])
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert not any(code.startswith("content.pdf") for code in codes(state))


def test_pdf_page_limit_bounds_tree_before_pages_are_flattened() -> None:
    class FakeReader:
        is_encrypted = False
        root_object = {
            "/Pages": {
                "/Type": "/Pages",
                "/Count": 1,
                "/Kids": [
                    {"/Type": "/Page"},
                    {"/Type": "/Page"},
                ],
            }
        }

        @property
        def pages(self) -> object:
            raise AssertionError("untrusted page tree was flattened")

    page_count, limit = _bounded_page_count(FakeReader(), 1)  # type: ignore[arg-type]
    assert page_count is None
    assert limit == "more than 1 pages"


def test_content_worker_is_terminated_at_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive", content=b"bounded")

    class FakeConnection:
        def close(self) -> None:
            return

    class FakeProcess:
        exitcode = None

        def __init__(self) -> None:
            self.terminated = False

        def start(self) -> None:
            return

        def join(self, timeout: float | None = None) -> None:
            return

        def is_alive(self) -> bool:
            return not self.terminated

        def terminate(self) -> None:
            self.terminated = True

    process = FakeProcess()

    class FakeContext:
        def Pipe(self, *, duplex: bool) -> tuple[FakeConnection, FakeConnection]:  # noqa: N802
            assert duplex is False
            return FakeConnection(), FakeConnection()

        def Process(self, **kwargs: object) -> FakeProcess:  # noqa: N802
            return process

    monkeypatch.setattr("archive_integrity_auditor.engine.multiprocessing.get_context", lambda method: FakeContext())
    state = audit_archive(
        archive,
        "generic-v2",
        Policy(content_validation="safe", content_timeout_seconds=0.01),
    )
    assert "content.timeout" in codes(state)
    assert state.skipped["content time safeguard"] == 1
    assert process.terminated


def test_corrupt_pdf_parser_and_type_mismatch(tmp_path: Path) -> None:
    content = b"%PDF-1.7\nthis is not a real pdf"
    record = manifest_record(content, path="documents/broken.pdf", media_type="application/pdf")
    archive, _ = make_generic_archive(tmp_path / "archive", content=content, record=record)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert "content.pdf-parse-failed" in codes(state)

    markup = b"<?xml version='1.0'?><html xmlns='http://www.w3.org/1999/xhtml'/>>"
    record = manifest_record(markup, path="documents/not-pdf.pdf", media_type="application/pdf")
    archive, _ = make_generic_archive(tmp_path / "other", content=markup, record=record)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert {"content.type-mismatch", "content.pdf-signature"} <= codes(state)

    xhtml = b"<?xml version='1.0'?><html xmlns='http://www.w3.org/1999/xhtml'/>"
    record = manifest_record(
        xhtml,
        path="documents/wrong-extension.pdf",
        media_type="application/xhtml+xml",
        representation="xhtml",
    )
    archive, _ = make_generic_archive(tmp_path / "extension", content=xhtml, record=record)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert "content.type-mismatch" in codes(state)


def test_markup_well_formed_error_page_and_encoding(tmp_path: Path) -> None:
    malformed = b"<?xml version='1.0'?><html><broken></html>"
    record = manifest_record(
        malformed,
        path="documents/broken.xhtml",
        media_type="application/xhtml+xml",
        representation="xhtml",
    )
    archive, _ = make_generic_archive(tmp_path / "malformed", content=malformed, record=record)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert "content.xml-not-well-formed" in codes(state)

    error_page = b"<!doctype html><html><body>Access denied</body></html>"
    record = manifest_record(
        error_page,
        path="documents/error.html",
        media_type="text/html",
        representation="html",
    )
    archive, _ = make_generic_archive(tmp_path / "error", content=error_page, record=record)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert "content.markup-error-page" in codes(state)

    invalid = b"<html>\xff</html>"
    record = manifest_record(invalid, path="documents/invalid.html", media_type="text/html")
    archive, _ = make_generic_archive(tmp_path / "encoding", content=invalid, record=record)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert "content.encoding-failed" in codes(state)


def test_binary_fallback_and_size_safeguard(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "binary", content=b"abcdef")
    state = audit_archive(archive, "generic-v2", Policy(content_validation="safe"))
    assert "content.binary-unvalidated" in codes(state)
    state = audit_archive(
        archive,
        "generic-v2",
        Policy(content_validation="safe", max_content_bytes=2),
    )
    assert "content.size-limit" in codes(state)
    assert "content.binary-unvalidated" not in codes(state)


def legacy_record(content: bytes, *, retrieved_at: str | None, include_later: bool) -> dict[str, object]:
    record: dict[str, object] = {
        "schema_version": 1,
        "file_name": "legacy.xhtml",
        "source_registry": "Companies House",
        "company_name": "EXAMPLE LIMITED",
        "company_number": "00000000",
        "filing_date": "2025-01-01",
        "filing_type": "AA",
        "description": "Example filing",
        "document_date": None,
        "filing_history_url": "https://fixture.invalid/company/00000000/filing-history",
        "document_url": "https://fixture.invalid/company/00000000/filing-history/doc-1/document?download=0&format=xhtml",
        "retrieved_at": retrieved_at,
        "retrieval_timestamp_status": "unknown" if retrieved_at is None else "recorded_at_download",
        "source_verified_on": "2025-01-01",
        "source_verification_method": "fixture",
        "source_verification_result": "download_succeeded",
        "media_type": "application/xhtml+xml",
        "page_count": None,
        "file_size_bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "document_quality_issues": [],
        "notes": None,
    }
    if include_later:
        record.update(
            {
                "description_dates": [],
                "filing_history_page_url": "https://fixture.invalid/company/00000000/filing-history?page=1",
                "filename_description_truncated": False,
                "document_representation": "xhtml",
                "related_filing_document_urls": [],
            }
        )
    return record


def test_legacy_synthetic_ids_skip_v2_checks_and_default_exit_passes(tmp_path: Path) -> None:
    root = tmp_path / "legacy"
    root.mkdir()
    content = b"<?xml version='1.0'?><html xmlns='http://www.w3.org/1999/xhtml'/>"
    (root / "legacy.xhtml").write_bytes(content)
    write_jsonl(root / "manifest.jsonl", [legacy_record(content, retrieved_at=None, include_later=False)])
    index = {
        "schema_version": 1,
        "source_registry": "Companies House",
        "company_name": "EXAMPLE LIMITED",
        "company_number": "00000000",
        "filing_date": "2025-01-01",
        "filing_type": "AA",
        "description": "Example filing",
        "description_dates": [],
        "document_url": "https://fixture.invalid/company/00000000/filing-history/doc-1/document?format=xhtml&download=0",
        "page_count_reported": None,
        "filing_history_page": 1,
        "filing_history_page_url": "https://fixture.invalid/company/00000000/filing-history?page=1",
    }
    write_jsonl(root / "filing-history-example-00000000.jsonl", [index])
    state = audit_archive(root, "auto", Policy(content_validation="off"))
    assert state.profile == "companies-house-legacy-v1"
    assert {
        "legacy.field-absent",
        "legacy.representation-derived",
        "legacy.original-retrieval-unknown",
    } <= codes(state)
    assert "manifest.record-id-mismatch" not in codes(state)
    assert state.skipped["v2 stable identifier checks not applicable to legacy-v1"] == 1
    assert not any(code.startswith("file.") for code in codes(state))
    assert not any(code.startswith("index.") for code in codes(state))
    assert main(["audit", str(root)]) == 0
