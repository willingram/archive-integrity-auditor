from __future__ import annotations

from pathlib import Path
from typing import Any

from ..models import AuditState, RetainedRecord
from ..policies import Policy
from .base import ProfileInfo


class GenericV2Profile:
    info = ProfileInfo(
        "generic-v2",
        "Source-neutral archive format v2 checks without registry-specific completeness semantics.",
        ("2.0",),
        False,
    )
    manifest_schema = "manifest-v2"

    def normalize_manifest(
        self,
        raw: dict[str, Any],
        line: int,
        state: AuditState,
    ) -> RetainedRecord | None:
        try:
            source = raw["source"]
            filing = raw["filing"]
            file_value = raw["file"]
            version = raw["version"]
            return RetainedRecord(
                raw=raw,
                line=line,
                record_id=str(raw["record_id"]),
                path=file_value["path"] if isinstance(file_value.get("path"), str) else None,
                size_bytes=file_value["size_bytes"] if isinstance(file_value.get("size_bytes"), int) else None,
                sha256=file_value["sha256"] if isinstance(file_value.get("sha256"), str) else None,
                media_type=file_value.get("media_type") if isinstance(file_value.get("media_type"), str) else None,
                page_count=file_value.get("page_count") if isinstance(file_value.get("page_count"), int) else None,
                adapter=source.get("adapter") if isinstance(source.get("adapter"), str) else None,
                entity_id=source.get("entity_id") if isinstance(source.get("entity_id"), str) else None,
                document_key=source.get("document_key") if isinstance(source.get("document_key"), str) else None,
                filing_key=source.get("filing_key") if isinstance(source.get("filing_key"), str) else None,
                representation=source.get("representation") if isinstance(source.get("representation"), str) else None,
                requested_url=source.get("requested_url") if isinstance(source.get("requested_url"), str) else None,
                final_url=source.get("final_url") if isinstance(source.get("final_url"), str) else None,
                filing_date=filing.get("date") if isinstance(filing.get("date"), str) else None,
                filing_type=filing.get("type") if isinstance(filing.get("type"), str) else None,
                description=filing.get("description") if isinstance(filing.get("description"), str) else None,
                version_status=version.get("status") if isinstance(version.get("status"), str) else "invalid",
                predecessor_id=(
                    version.get("predecessor_record_id") if isinstance(version.get("predecessor_record_id"), str) else None
                ),
                successor_id=(
                    version.get("successor_record_id") if isinstance(version.get("successor_record_id"), str) else None
                ),
            )
        except (KeyError, TypeError):
            state.skip("manifest record normalization failed")
            return None

    def reconcile(self, root: Path, records: list[RetainedRecord], state: AuditState, policy: Policy) -> None:
        return
