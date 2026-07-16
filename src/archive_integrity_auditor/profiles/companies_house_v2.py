from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..models import AuditState, Finding, Location, RetainedRecord
from ..policies import Policy
from ..schema import iter_jsonl, validation_errors
from ..stable_ids import stable_digest
from .base import ProfileInfo
from .generic_v2 import GenericV2Profile


class CompaniesHouseV2Profile(GenericV2Profile):
    info = ProfileInfo(
        "companies-house-v2",
        "Archive v2 plus company-scoped Companies House filing-index reconciliation.",
        ("2.0",),
        True,
    )
    manifest_schema = "manifest-companies-house-v2"

    def normalize_manifest(
        self,
        raw: dict[str, Any],
        line: int,
        state: AuditState,
    ) -> RetainedRecord | None:
        record = super().normalize_manifest(raw, line, state)
        if record is None:
            return None
        if record.adapter != "companies-house-html":
            state.add(
                Finding(
                    "profile.adapter-mismatch",
                    "error",
                    "Manifest adapter does not match profile",
                    "Companies House v2 records must use the companies-house-html adapter.",
                    Location("manifest.jsonl", line, "source.adapter"),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected="companies-house-html",
                    actual=record.adapter,
                    profile=state.profile,
                    remediation="Select the correct profile or restore the producer's adapter identity.",
                )
            )
        source = raw.get("source")
        if isinstance(source, dict):
            for field in ("requested_url", "final_url", "index_url"):
                _check_https_url(source.get(field), "manifest.jsonl", line, f"source.{field}", state)
        return record

    def reconcile(self, root: Path, records: list[RetainedRecord], state: AuditState, policy: Policy) -> None:
        index_dir = root / "indexes"
        index_records: list[tuple[dict[str, Any], str, int]] = []
        if not index_dir.is_dir():
            for missing_entity in sorted(
                {record.entity_id for record in records if record.version_status == "current" and record.entity_id is not None}
            ):
                state.add(
                    Finding(
                        "index.missing-entity-index",
                        "error",
                        "Company index missing",
                        f"No indexes directory exists for current entity {missing_entity!r}.",
                        Location("indexes"),
                        entity_id=missing_entity,
                        profile=state.profile,
                        remediation="Restore the producer's latest successful index for this entity.",
                    )
                )
            return
        seen_index_ids: dict[str, tuple[str, int]] = {}
        for path in sorted(index_dir.glob("*.jsonl"), key=lambda item: item.name.casefold()):
            relative = path.relative_to(root).as_posix()
            last_filing_date: str | None = None
            try:
                events = iter_jsonl(path)
                for event in events:
                    if event.value is None:
                        state.add(
                            Finding(
                                f"jsonl.{event.kind}",
                                "error",
                                "Invalid index JSONL record",
                                event.message or "Invalid JSONL record.",
                                Location(relative, event.line),
                                profile=state.profile,
                                remediation="Regenerate the index from a trusted producer run.",
                            )
                        )
                        continue
                    for field, message in validation_errors("index-companies-house-v2", event.value):
                        state.add(
                            Finding(
                                "schema.index-invalid",
                                "error",
                                "Index schema violation",
                                message,
                                Location(relative, event.line, field),
                                index_record_id=_string(event.value.get("index_record_id")),
                                entity_id=_string(event.value.get("entity_id")),
                                profile=state.profile,
                                remediation="Regenerate the index with a compatible v2 producer.",
                            )
                        )
                    _check_https_url(
                        event.value.get("source_index_url"),
                        relative,
                        event.line,
                        "source_index_url",
                        state,
                    )
                    representations = event.value.get("representations")
                    if isinstance(representations, list):
                        for position, representation in enumerate(representations):
                            if isinstance(representation, dict):
                                _check_https_url(
                                    representation.get("requested_url"),
                                    relative,
                                    event.line,
                                    f"representations.{position}.requested_url",
                                    state,
                                )
                    filing_date = event.value.get("filing_date")
                    if isinstance(filing_date, str):
                        if last_filing_date is not None and filing_date < last_filing_date:
                            state.add(
                                Finding(
                                    "index.order-invalid",
                                    "error",
                                    "Index is not chronological",
                                    "Filing-index records must be ordered oldest to newest.",
                                    Location(relative, event.line, "filing_date"),
                                    index_record_id=_string(event.value.get("index_record_id")),
                                    entity_id=_string(event.value.get("entity_id")),
                                    expected=f"date on or after {last_filing_date}",
                                    actual=filing_date,
                                    profile=state.profile,
                                    remediation="Regenerate the latest complete chronological company index.",
                                )
                            )
                        last_filing_date = filing_date
                    index_id = _string(event.value.get("index_record_id"))
                    adapter = _string(event.value.get("source_adapter"))
                    entity_id = _string(event.value.get("entity_id"))
                    filing_key = _string(event.value.get("filing_key"))
                    if index_id and adapter and entity_id and filing_key:
                        expected_index_id = stable_digest(adapter, entity_id, filing_key)
                        if index_id != expected_index_id:
                            state.add(
                                Finding(
                                    "index.record-id-mismatch",
                                    "error",
                                    "Index stable identifier mismatch",
                                    "The index record ID does not match its canonical source identity.",
                                    Location(relative, event.line, "index_record_id"),
                                    entity_id=entity_id,
                                    index_record_id=index_id,
                                    expected=expected_index_id,
                                    actual=index_id,
                                    profile=state.profile,
                                    remediation="Restore the producer-generated index ID; do not bless a substituted value.",
                                )
                            )
                    if index_id:
                        if index_id in seen_index_ids:
                            state.add(
                                Finding(
                                    "index.duplicate-record-id",
                                    "error",
                                    "Duplicate index record ID",
                                    f"Index ID also occurs at {seen_index_ids[index_id]}.",
                                    Location(relative, event.line, "index_record_id"),
                                    index_record_id=index_id,
                                    profile=state.profile,
                                    remediation="Preserve one authoritative observation for each index record ID.",
                                )
                            )
                        else:
                            seen_index_ids[index_id] = (relative, event.line)
                    index_records.append((event.value, relative, event.line))
            except OSError as exc:
                state.add(
                    Finding(
                        "index.read-failed",
                        "error",
                        "Index could not be read",
                        str(exc),
                        Location(relative),
                        profile=state.profile,
                        remediation="Restore readable index metadata.",
                    )
                )

        current_by_identity: dict[tuple[str | None, str | None, str | None, str | None], list[RetainedRecord]] = defaultdict(list)
        for record in records:
            if record.version_status == "current":
                current_by_identity[record.identity].append(record)
        represented: set[tuple[str | None, str | None, str | None, str | None]] = set()
        indexed_entities: set[str] = set()
        for index, relative, line in index_records:
            entity = _string(index.get("entity_id"))
            adapter = _string(index.get("source_adapter"))
            if entity:
                indexed_entities.add(entity)
            representations = index.get("representations")
            if not isinstance(representations, list):
                continue
            for position, representation in enumerate(representations):
                if not isinstance(representation, dict):
                    continue
                identity = (
                    adapter,
                    entity,
                    _string(representation.get("document_key")),
                    _string(representation.get("representation")),
                )
                represented.add(identity)
                matches = current_by_identity.get(identity, [])
                if len(matches) != 1:
                    state.add(
                        Finding(
                            "index.current-cardinality",
                            "error",
                            "Index representation has wrong current cardinality",
                            "A downloadable index representation must match exactly one current manifest record in "
                            "the same company and representation.",
                            Location(relative, line, f"representations.{position}"),
                            source_key=identity[2],
                            entity_id=entity,
                            index_record_id=_string(index.get("index_record_id")),
                            expected=1,
                            actual=len(matches),
                            profile=state.profile,
                            remediation="Restore the missing record or resolve duplicate current versions.",
                        )
                    )
                    continue
                record = matches[0]
                drift = {
                    "filing.date": (index.get("filing_date"), record.filing_date),
                    "filing.type": (index.get("filing_type"), record.filing_type),
                    "filing.description": (index.get("description"), record.description),
                    "source.requested_url": (representation.get("requested_url"), record.requested_url),
                }
                for field, (latest, retained) in drift.items():
                    if latest != retained:
                        state.add(
                            Finding(
                                "index.metadata-drift",
                                "warning",
                                "Source metadata drift",
                                "The latest index metadata differs from the retrieval-time manifest snapshot.",
                                Location(relative, line, field),
                                record.record_id,
                                record.document_key,
                                record.entity_id,
                                _string(index.get("index_record_id")),
                                retained,
                                latest,
                                state.profile,
                                remediation="Review the source change; do not rewrite historical provenance blindly.",
                            )
                        )
        for identity, matches in sorted(current_by_identity.items(), key=lambda item: str(item[0])):
            if identity not in represented:
                for record in matches:
                    state.add(
                        Finding(
                            "index.manifest-current-absent",
                            "error",
                            "Current manifest record absent from latest index",
                            "The current record is not represented by the latest archived company index.",
                            Location(record.path, record.line),
                            record.record_id,
                            record.document_key,
                            record.entity_id,
                            expected="one matching index representation",
                            actual=0,
                            profile=state.profile,
                            remediation="Re-index the company or document a future explicit source-removed state.",
                        )
                    )
        for entity in sorted(
            {record.entity_id for record in records if record.version_status == "current" and record.entity_id} - indexed_entities
        ):
            state.add(
                Finding(
                    "index.missing-entity-index",
                    "error",
                    "Company index missing",
                    "Current manifest records exist without a corresponding company index.",
                    Location("indexes"),
                    entity_id=entity,
                    profile=state.profile,
                    remediation="Restore the latest successful index for this company.",
                )
            )


def _string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _check_https_url(
    value: object,
    path: str,
    line: int,
    field: str,
    state: AuditState,
) -> None:
    parsed = urlsplit(value) if isinstance(value, str) else None
    if parsed is not None and parsed.scheme.casefold() == "https" and parsed.netloc:
        return
    state.add(
        Finding(
            "schema.url-invalid",
            "error",
            "Companies House URL is not absolute HTTPS",
            "The profile contract requires absolute HTTPS source URLs.",
            Location(path, line, field),
            expected="absolute HTTPS URL",
            actual=value,
            profile=state.profile,
            remediation="Restore the exact HTTPS URL emitted by the compatible producer.",
        )
    )
