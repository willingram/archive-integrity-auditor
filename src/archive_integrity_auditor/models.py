"""Public finding and report models."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from . import CHECK_VERSION

Severity = Literal["error", "warning", "info"]
SEVERITY_ORDER: dict[str, int] = {"error": 0, "warning": 1, "info": 2}


@dataclass(frozen=True)
class Location:
    path: str | None = None
    line: int | None = None
    field: str | None = None


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    title: str
    message: str
    location: Location = field(default_factory=Location)
    record_id: str | None = None
    source_key: str | None = None
    entity_id: str | None = None
    index_record_id: str | None = None
    expected: Any = None
    actual: Any = None
    profile: str = "unknown"
    check_version: str = CHECK_VERSION
    remediation: str = "Review the archive producer and replace only from a trusted source."

    def sort_key(self) -> tuple[Any, ...]:
        return (
            SEVERITY_ORDER[self.severity],
            self.code,
            self.record_id or self.source_key or self.index_record_id or "",
            self.location.path or "",
            self.location.line or 0,
            self.location.field or "",
            self.message,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Observation:
    path: str
    absolute_path: str
    exists: bool
    regular: bool
    size_bytes: int | None = None
    sha256: str | None = None
    read_error: str | None = None


@dataclass
class RetainedRecord:
    raw: dict[str, Any]
    line: int
    record_id: str
    path: str | None
    size_bytes: int | None
    sha256: str | None
    media_type: str | None
    page_count: int | None
    adapter: str | None = None
    entity_id: str | None = None
    document_key: str | None = None
    filing_key: str | None = None
    representation: str | None = None
    requested_url: str | None = None
    final_url: str | None = None
    filing_date: str | None = None
    filing_type: str | None = None
    description: str | None = None
    version_status: str = "current"
    predecessor_id: str | None = None
    successor_id: str | None = None

    @property
    def identity(self) -> tuple[str | None, str | None, str | None, str | None]:
        return (self.adapter, self.entity_id, self.document_key, self.representation)


@dataclass
class AuditState:
    root: str
    profile: str
    schema_version: str | None
    policy: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)
    skipped: Counter[str] = field(default_factory=Counter)
    records: list[RetainedRecord] = field(default_factory=list)
    observations: dict[str, Observation] = field(default_factory=dict)
    files_examined: int = 0
    bytes_examined: int = 0
    retained_bytes: int = 0
    retained_byte_exclusions: int = 0
    hard_error: str | None = None

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def skip(self, reason: str, count: int = 1) -> None:
        self.skipped[reason] += count
