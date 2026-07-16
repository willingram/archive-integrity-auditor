from __future__ import annotations

import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

from ..models import Finding, Location, RetainedRecord
from ..policies import Policy
from .base import DetectedType

ERROR_SIGNATURES = (
    "access denied",
    "403 forbidden",
    "service unavailable",
    "temporarily unavailable",
    "internal server error",
    "request blocked",
)


class _TolerantHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.root is None:
            self.root = tag.casefold()


class MarkupValidator:
    media_types = frozenset({"application/xml", "text/xml", "application/xhtml+xml", "text/html"})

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
        try:
            data = path.read_bytes()
        except OSError as exc:
            return [
                Finding(
                    "content.read-failed",
                    "error",
                    "Content validation read failed",
                    str(exc),
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    profile=profile,
                )
            ]
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            return [
                Finding(
                    "content.encoding-failed",
                    "error",
                    "Markup encoding failed",
                    f"Markup could not be decoded as UTF-8: {exc}",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected="UTF-8 markup",
                    actual=f"decode error at byte {exc.start}",
                    profile=profile,
                    remediation="Check the declared encoding and retained source bytes.",
                )
            ]
        lower = text[:200_000].casefold()
        signature = next((item for item in ERROR_SIGNATURES if item in lower), None)
        if signature:
            findings.append(
                Finding(
                    "content.markup-error-page",
                    "error",
                    "Upstream error page signature",
                    f"Markup contains an obvious upstream failure signature: {signature!r}.",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected="source document markup",
                    actual=signature,
                    profile=profile,
                    remediation="Retrieve the actual document after confirming source access.",
                )
            )
        declared = record.media_type or ""
        if declared in {"application/xml", "text/xml", "application/xhtml+xml"}:
            try:
                root = ET.fromstring(text)  # noqa: S314 - stdlib parser does not fetch external resources
            except ET.ParseError as exc:
                findings.append(
                    Finding(
                        "content.xml-not-well-formed",
                        "error",
                        "XML is not well formed",
                        str(exc),
                        location,
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        expected="well-formed XML",
                        actual="parse error",
                        profile=profile,
                        remediation="Retrieve the source again or correct the producing export.",
                    )
                )
                return findings
            tag = str(root.tag)
            if declared == "application/xhtml+xml" and not (tag == "html" or tag.endswith("}html")):
                findings.append(
                    Finding(
                        "content.xhtml-root-mismatch",
                        "error",
                        "Unexpected XHTML root",
                        "Declared XHTML does not have an html root element.",
                        location,
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        expected="html root",
                        actual=tag,
                        profile=profile,
                        remediation="Verify the media type and original representation.",
                    )
                )
        else:
            try:
                parser = _TolerantHtmlParser()
                parser.feed(text)
                parser.close()
            except Exception as exc:  # noqa: BLE001 - parser failures are findings by contract
                findings.append(
                    Finding(
                        "content.html-parse-failed",
                        "error",
                        "HTML parsing failed",
                        f"{type(exc).__name__}: {exc}",
                        location,
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        profile=profile,
                    )
                )
            else:
                if parser.root not in {"html", None}:
                    findings.append(
                        Finding(
                            "content.html-root-unusual",
                            "warning",
                            "Unusual HTML root",
                            f"The first HTML element is {parser.root!r}, not 'html'.",
                            location,
                            record.record_id,
                            record.document_key,
                            record.entity_id,
                            expected="html",
                            actual=parser.root,
                            profile=profile,
                            remediation="Review whether the payload is the intended HTML representation.",
                        )
                    )
        return findings
