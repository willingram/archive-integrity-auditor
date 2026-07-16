from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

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
            page_count, limit_observation = _bounded_page_count(reader, policy.max_pdf_pages)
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
        if limit_observation is not None:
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
                    actual=limit_observation,
                    profile=profile,
                    remediation="Raise max_pdf_pages only after reviewing the artifact's trust and size.",
                )
            )
            return findings
        assert page_count is not None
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


def _bounded_page_count(reader: PdfReader, maximum: int) -> tuple[int | None, int | str | None]:
    """Count page-tree leaves without asking pypdf to flatten an untrusted tree."""

    root = _resolve(reader.root_object)
    if not isinstance(root, Mapping):
        raise ValueError("PDF catalog is not a dictionary")
    pages_reference = root.get("/Pages")
    pages_root = _resolve(pages_reference)
    if not isinstance(pages_root, Mapping):
        raise ValueError("PDF catalog has no valid /Pages tree")
    declared = pages_root.get("/Count")
    if isinstance(declared, int) and not isinstance(declared, bool) and declared > maximum:
        return None, declared

    # A valid page tree needs approximately one leaf per page. This separate node
    # ceiling prevents a hostile tree of empty intermediate nodes from bypassing
    # the page ceiling while still allowing ordinary balanced page trees.
    node_limit = max(128, maximum * 4 + 16)
    stack: list[Any] = [pages_reference]
    seen: set[tuple[str, int, int] | tuple[str, int]] = set()
    page_count = 0
    visited = 0
    while stack:
        reference = stack.pop()
        key = _object_key(reference)
        if key in seen:
            raise ValueError("PDF page tree contains a cycle or repeated node")
        seen.add(key)
        node = _resolve(reference)
        if not isinstance(node, Mapping):
            raise ValueError("PDF page-tree node is not a dictionary")
        visited += 1
        if visited > node_limit:
            return None, f"more than {node_limit} page-tree nodes"
        if str(node.get("/Type")) == "/Page":
            page_count += 1
            if page_count > maximum:
                return None, f"more than {maximum} pages"
            continue
        children = node.get("/Kids")
        if not isinstance(children, Sequence) or isinstance(children, (str, bytes, bytearray)):
            raise ValueError("PDF page-tree branch has no valid /Kids array")
        if len(children) + visited > node_limit:
            return None, f"more than {node_limit} page-tree nodes"
        stack.extend(reversed(children))
    return page_count, None


def _resolve(value: Any) -> Any:
    resolver = getattr(value, "get_object", None)
    return resolver() if callable(resolver) else value


def _object_key(value: Any) -> tuple[str, int, int] | tuple[str, int]:
    idnum = getattr(value, "idnum", None)
    generation = getattr(value, "generation", None)
    if isinstance(idnum, int) and isinstance(generation, int):
        return ("indirect", idnum, generation)
    return ("direct", id(value))
