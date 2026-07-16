from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..models import AuditState, Finding, Location, RetainedRecord
from ..policies import Policy
from ..schema import iter_jsonl
from .base import ProfileInfo

LEGACY_REQUIRED = {
    "schema_version",
    "file_name",
    "source_registry",
    "company_name",
    "company_number",
    "filing_date",
    "filing_type",
    "description",
    "document_url",
    "retrieved_at",
    "retrieval_timestamp_status",
    "media_type",
    "file_size_bytes",
    "sha256",
}
KNOWN_LATER_FIELDS = (
    "description_dates",
    "filing_history_page_url",
    "filename_description_truncated",
    "document_representation",
    "related_filing_document_urls",
)


class CompaniesHouseLegacyV1Profile:
    info = ProfileInfo(
        "companies-house-legacy-v1",
        "Read-only compatibility for the documented mixed-shape flat Companies House schema-v1 archive.",
        ("1",),
        True,
    )
    manifest_schema = None

    def normalize_manifest(
        self,
        raw: dict[str, Any],
        line: int,
        state: AuditState,
    ) -> RetainedRecord | None:
        if raw.get("schema_version") != 1:
            state.add(
                Finding(
                    "legacy.unsupported-record-version",
                    "error",
                    "Unsupported legacy record version",
                    "Legacy compatibility accepts only integer schema_version 1.",
                    Location("manifest.jsonl", line, "schema_version"),
                    profile=state.profile,
                )
            )
            return None
        for field in sorted(LEGACY_REQUIRED - raw.keys()):
            state.add(
                Finding(
                    "legacy.required-field-missing",
                    "error",
                    "Required legacy field missing",
                    f"The documented legacy field {field!r} is absent.",
                    Location("manifest.jsonl", line, field),
                    profile=state.profile,
                    remediation="Recover the original manifest record; do not invent provenance or byte metadata.",
                )
            )
        for field in KNOWN_LATER_FIELDS:
            if field not in raw:
                state.add(
                    Finding(
                        "legacy.field-absent",
                        "warning",
                        "Later legacy field absent",
                        f"Mixed schema-v1 record omits later-added field {field!r}.",
                        Location("manifest.jsonl", line, field),
                        profile=state.profile,
                        remediation="Migrate with a tool that records every derivation explicitly.",
                    )
                )
        if raw.get("retrieved_at") is None:
            state.add(
                Finding(
                    "legacy.original-retrieval-unknown",
                    "warning",
                    "Original retrieval timestamp unknown",
                    "The record explicitly preserves a null retrieval timestamp; no filesystem time was substituted.",
                    Location("manifest.jsonl", line, "retrieved_at"),
                    profile=state.profile,
                    remediation="Preserve the null value during migration and retain its status explanation.",
                )
            )
        representation = raw.get("document_representation")
        if not isinstance(representation, str):
            representation = _derive_representation(raw)
            state.add(
                Finding(
                    "legacy.representation-derived",
                    "warning",
                    "Representation derived for compatibility",
                    "Representation was derived only to scope safe checks; the original record remains unchanged.",
                    Location("manifest.jsonl", line, "document_representation"),
                    expected="explicit representation",
                    actual=representation,
                    profile=state.profile,
                    remediation="Record this derivation method in any v2 migration.",
                )
            )
        required_values = (raw.get("file_name"), raw.get("file_size_bytes"), raw.get("sha256"))
        if not (
            isinstance(required_values[0], str) and isinstance(required_values[1], int) and isinstance(required_values[2], str)
        ):
            state.skip("legacy record lacks safe byte metadata")
            return None
        document_url = raw.get("document_url") if isinstance(raw.get("document_url"), str) else None
        document_key = _document_key(document_url)
        return RetainedRecord(
            raw,
            line,
            f"legacy-line-{line}",
            required_values[0],
            required_values[1],
            required_values[2],
            raw.get("media_type") if isinstance(raw.get("media_type"), str) else None,
            raw.get("page_count") if isinstance(raw.get("page_count"), int) else None,
            "companies-house-html",
            raw.get("company_number") if isinstance(raw.get("company_number"), str) else None,
            document_key,
            document_key,
            representation,
            document_url,
            document_url,
            raw.get("filing_date") if isinstance(raw.get("filing_date"), str) else None,
            raw.get("filing_type") if isinstance(raw.get("filing_type"), str) else None,
            raw.get("description") if isinstance(raw.get("description"), str) else None,
        )

    def reconcile(self, root: Path, records: list[RetainedRecord], state: AuditState, policy: Policy) -> None:
        current: dict[tuple[str | None, str], list[RetainedRecord]] = defaultdict(list)
        for record in records:
            if record.entity_id and record.requested_url:
                current[(record.entity_id, canonical_url(record.requested_url, policy))].append(record)
        represented: set[tuple[str | None, str]] = set()
        indexed_entities: set[str] = set()
        for path in sorted(root.glob("filing-history-*.jsonl"), key=lambda item: item.name.casefold()):
            relative = path.name
            try:
                for event in iter_jsonl(path):
                    if event.value is None:
                        state.add(
                            Finding(
                                f"jsonl.{event.kind}",
                                "error",
                                "Invalid legacy index JSONL record",
                                event.message or "Invalid JSONL record.",
                                Location(relative, event.line),
                                profile=state.profile,
                            )
                        )
                        continue
                    entity = event.value.get("company_number")
                    if isinstance(entity, str):
                        indexed_entities.add(entity)
                    documents = event.value.get("documents")
                    urls: list[str] = []
                    if isinstance(documents, list):
                        urls.extend(
                            item["document_url"]
                            for item in documents
                            if isinstance(item, dict) and isinstance(item.get("document_url"), str)
                        )
                    elif isinstance(event.value.get("document_url"), str):
                        urls.append(event.value["document_url"])
                    for url in urls:
                        identity = (entity if isinstance(entity, str) else None, canonical_url(url, policy))
                        represented.add(identity)
                        matches = current.get(identity, [])
                        if len(matches) != 1:
                            state.add(
                                Finding(
                                    "index.current-cardinality",
                                    "error",
                                    "Legacy index URL has wrong manifest cardinality",
                                    "The URL must match exactly one manifest record in the same company.",
                                    Location(relative, event.line, "document_url"),
                                    entity_id=identity[0],
                                    expected=1,
                                    actual=len(matches),
                                    profile=state.profile,
                                )
                            )
            except OSError as exc:
                state.add(
                    Finding(
                        "index.read-failed",
                        "error",
                        "Legacy index could not be read",
                        str(exc),
                        Location(relative),
                        profile=state.profile,
                    )
                )
        for identity, matches in current.items():
            if identity not in represented:
                for record in matches:
                    state.add(
                        Finding(
                            "index.manifest-current-absent",
                            "error",
                            "Legacy manifest record absent from index",
                            "The current manifest URL is absent from the same company's archived index.",
                            Location(record.path, record.line),
                            record.record_id,
                            record.document_key,
                            record.entity_id,
                            profile=state.profile,
                        )
                    )
        for entity in sorted({record.entity_id for record in records if record.entity_id} - indexed_entities):
            state.add(
                Finding(
                    "index.missing-entity-index",
                    "error",
                    "Legacy company index missing",
                    "Manifest records exist without a filing-history index for this company.",
                    entity_id=entity,
                    profile=state.profile,
                )
            )


def canonical_url(value: str, policy: Policy) -> str:
    parts = urlsplit(value)
    ignored = {item.casefold() for item in policy.ignored_url_query_parameters}
    query = urlencode(
        sorted((key, item) for key, item in parse_qsl(parts.query, keep_blank_values=True) if key.casefold() not in ignored)
    )
    return urlunsplit((parts.scheme.casefold(), parts.netloc.casefold(), parts.path, query, ""))


def _derive_representation(raw: dict[str, Any]) -> str:
    url = raw.get("document_url")
    if isinstance(url, str):
        query = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
        if query.get("format"):
            return query["format"].casefold()
    name = raw.get("file_name")
    if isinstance(name, str):
        return Path(name).suffix.lstrip(".").casefold() or "binary"
    return "unknown"


def _document_key(url: str | None) -> str | None:
    if not url:
        return None
    parts = [part for part in urlsplit(url).path.split("/") if part]
    try:
        index = parts.index("filing-history")
        return parts[index + 1]
    except (ValueError, IndexError):
        return url
