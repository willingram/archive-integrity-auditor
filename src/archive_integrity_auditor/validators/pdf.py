from __future__ import annotations

from pathlib import Path

from pypdf import PdfReader

from ..models import Finding, Location, RetainedRecord
from ..policies import Policy
from .base import DetectedType


class PdfValidator:
    media_types = frozenset({"application/pdf"})

    def validate(
        self,
        path: Path,
        record: RetainedRecord,
        detected: DetectedType,
        policy: Policy,
        profile: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        location = Location(record.path, record.line, "file")
        if detected.media_type != "application/pdf":
            findings.append(
                Finding(
                    "content.pdf-signature",
                    "error",
                    "PDF signature missing",
                    "A PDF was declared but the file does not begin with the PDF magic signature.",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected="%PDF-",
                    actual=detected.signature,
                    profile=profile,
                    remediation="Retrieve the intended PDF again; do not rename an unrelated payload as PDF.",
                )
            )
            return findings
        try:
            reader = PdfReader(str(path), strict=False)
            encrypted = bool(reader.is_encrypted)
            validation = record.raw.get("validation")
            recorded_encryption = validation.get("encrypted") if isinstance(validation, dict) else None
            if isinstance(recorded_encryption, bool) and recorded_encryption != encrypted:
                findings.append(
                    Finding(
                        "content.pdf-encryption-mismatch",
                        "error",
                        "PDF encryption status mismatch",
                        "The parser's encryption observation differs from the manifest.",
                        location,
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        expected=recorded_encryption,
                        actual=encrypted,
                        profile=profile,
                        remediation="Verify the retained content version and regenerate validation metadata.",
                    )
                )
            if encrypted:
                findings.append(
                    Finding(
                        "content.pdf-encrypted",
                        "warning",
                        "PDF is encrypted",
                        "The PDF is encrypted; page-level structural validation may be incomplete.",
                        location,
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        expected=False,
                        actual=True,
                        profile=profile,
                        remediation="Confirm that encryption is expected and validate with an approved PDF reader.",
                    )
                )
                return findings
            page_count = len(reader.pages)
        except Exception as exc:  # noqa: BLE001 - parser failures are findings by contract
            findings.append(
                Finding(
                    "content.pdf-parse-failed",
                    "error",
                    "PDF could not be parsed",
                    f"The safe PDF parser rejected the file: {type(exc).__name__}: {exc}",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected="parseable PDF structure",
                    actual=type(exc).__name__,
                    profile=profile,
                    remediation="Retrieve the source again or inspect the retained bytes in a sandboxed PDF tool.",
                )
            )
            return findings
        if page_count > policy.max_pdf_pages:
            findings.append(
                Finding(
                    "content.pdf-page-limit",
                    "warning",
                    "PDF page safeguard exceeded",
                    "Page-level validation stopped at the configured safeguard.",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected=f"at most {policy.max_pdf_pages} pages",
                    actual=page_count,
                    profile=profile,
                    remediation="Raise max_pdf_pages only after reviewing the artifact's trust and size.",
                )
            )
        if record.page_count is not None and record.page_count != page_count:
            findings.append(
                Finding(
                    "content.pdf-page-count-mismatch",
                    "error",
                    "PDF page count mismatch",
                    "The parsed page count differs from the manifest.",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected=record.page_count,
                    actual=page_count,
                    profile=profile,
                    remediation="Verify the producer's page count and the retained file version.",
                )
            )
        return findings
