"""Profile API shared by source-neutral engine and source-specific rules."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ..models import AuditState, RetainedRecord
from ..policies import Policy


@dataclass(frozen=True)
class ProfileInfo:
    name: str
    description: str
    archive_versions: tuple[str, ...]
    source_specific: bool


class Profile(Protocol):
    @property
    def info(self) -> ProfileInfo: ...

    @property
    def manifest_schema(self) -> str | None: ...

    def normalize_manifest(
        self,
        raw: dict[str, Any],
        line: int,
        state: AuditState,
    ) -> RetainedRecord | None: ...

    def reconcile(self, root: Path, records: list[RetainedRecord], state: AuditState, policy: Policy) -> None: ...
