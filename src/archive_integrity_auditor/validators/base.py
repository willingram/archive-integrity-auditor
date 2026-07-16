"""Content-validator protocol and registry."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..models import Finding, RetainedRecord
from ..policies import Policy


@dataclass(frozen=True)
class DetectedType:
    media_type: str | None
    signature: str


class Validator(Protocol):
    media_types: frozenset[str]

    def validate(
        self,
        path: Path,
        record: RetainedRecord,
        detected: DetectedType,
        policy: Policy,
        profile: str,
    ) -> list[Finding]: ...


def detect_type(path: Path) -> DetectedType:
    try:
        with path.open("rb") as handle:
            prefix = handle.read(4096)
    except OSError:
        return DetectedType(None, "unreadable")
    stripped = prefix.lstrip()
    lower = stripped[:512].lower()
    if prefix.startswith(b"%PDF-"):
        return DetectedType("application/pdf", "pdf-magic")
    if lower.startswith(b"<?xml"):
        if b"xhtml" in lower or b"<html" in lower:
            return DetectedType("application/xhtml+xml", "xml-xhtml-root")
        return DetectedType("application/xml", "xml-declaration")
    if b"<html" in lower or lower.startswith(b"<!doctype html"):
        return DetectedType("text/html", "html-root")
    return DetectedType("application/octet-stream", "unknown-binary")


def declared_type_matches(declared: str | None, detected: str | None) -> bool:
    if declared == detected:
        return True
    xml_family = {"application/xml", "text/xml", "application/xhtml+xml"}
    return declared in xml_family and detected in xml_family
