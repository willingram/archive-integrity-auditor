from __future__ import annotations

from pathlib import Path

from ..models import Finding, Location, RetainedRecord
from ..policies import Policy
from .base import DetectedType


class BinaryValidator:
    media_types = frozenset({"application/octet-stream"})

    def validate(
        self,
        path: Path,
        record: RetainedRecord,
        detected: DetectedType,
        policy: Policy,
        profile: str,
    ) -> list[Finding]:
        return [
            Finding(
                code="content.binary-unvalidated",
                severity="info",
                title="No structural validator",
                message="The file passed byte hashing, but no structural validator is available for this type.",
                location=Location(record.path, record.line, "file.media_type"),
                record_id=record.record_id,
                source_key=record.document_key,
                entity_id=record.entity_id,
                expected="a registered structural validator",
                actual=detected.media_type,
                profile=profile,
                remediation="Review the file with a trusted format-specific tool if structural assurance is required.",
            )
        ]
