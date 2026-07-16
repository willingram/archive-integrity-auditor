from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest


def pytest_configure(config: pytest.Config) -> None:
    """Use a process-unique workspace temp root across sandboxed Windows identities."""
    if config.option.basetemp is None:
        config.option.basetemp = str(Path.cwd() / f".pytest-tmp-{os.getpid()}")


@pytest.fixture
def producer_fixture() -> Path:
    return Path(__file__).parents[1] / "examples" / "companies-house-v2"


@pytest.fixture
def copied_producer_fixture(tmp_path: Path, producer_fixture: Path) -> Path:
    target = tmp_path / "archive"
    shutil.copytree(producer_fixture, target)
    return target


def stable_digest(*parts: str) -> str:
    payload = json.dumps(list(parts), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def archive_metadata(adapter: str = "example-source", roots: list[str] | None = None) -> dict[str, Any]:
    return {
        "schema_version": "2.0",
        "format_version": {"major": 2, "minor": 0},
        "created_at": "2025-01-01T00:00:00Z",
        "producer": {"name": "test-producer", "version": "1.0"},
        "filename_policy": {
            "id": "test-v2",
            "max_filename_bytes": 200,
            "max_relative_path_bytes": 240,
            "case_insensitive_collisions": True,
        },
        "source_adapters": [adapter],
        "content_roots": roots or ["documents"],
    }


def manifest_record(
    content: bytes,
    *,
    path: str = "documents/example.bin",
    adapter: str = "example-source",
    entity: str = "entity-1",
    document_key: str = "document-1",
    representation: str = "binary",
    media_type: str | None = "application/octet-stream",
    record_id: str | None = None,
    status: str = "current",
    predecessor: str | None = None,
    successor: str | None = None,
    requested_url: str = "https://fixture.invalid/document?format=bin&download=0",
) -> dict[str, Any]:
    digest = hashlib.sha256(content).hexdigest()
    return {
        "schema_version": "2.0",
        "record_id": record_id or stable_digest(adapter, document_key, representation, digest),
        "source": {
            "adapter": adapter,
            "entity_id": entity,
            "entity_name": "Example Entity",
            "entity_name_override": None,
            "filing_key": f"filing:{document_key}",
            "document_key": document_key,
            "representation": representation,
            "requested_url": requested_url,
            "final_url": requested_url,
            "index_url": f"https://fixture.invalid/{entity}/index",
        },
        "filing": {
            "date": "2025-01-01",
            "type": "EX",
            "description": "Example document",
            "description_dates": [],
        },
        "file": {
            "path": path,
            "media_type": media_type,
            "size_bytes": len(content),
            "sha256": digest,
            "page_count": None,
        },
        "validation": {
            "status": "valid",
            "detected_media_type": media_type,
            "encrypted": None,
            "observations": [],
        },
        "provenance": {
            "first_retrieved_at": "2025-01-01T00:00:00Z",
            "last_remote_verified_at": None,
            "latest_remote_observed_at": "2025-01-01T00:00:00Z",
            "latest_remote_result": "downloaded",
            "http": {"etag": None, "last_modified": None},
        },
        "version": {
            "status": status,
            "predecessor_record_id": predecessor,
            "successor_record_id": successor,
        },
        "related_representation_ids": [],
        "naming": {
            "original_candidate": Path(path).name,
            "description_truncated": False,
            "collision_resolution": None,
        },
        "source_quality_issues": [],
        "notes": None,
        "migration": None,
    }


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def write_jsonl(path: Path, values: list[Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n" for value in values),
        encoding="utf-8",
    )


def make_generic_archive(
    root: Path,
    *,
    content: bytes = b"example bytes\n",
    record: dict[str, Any] | None = None,
    create_file: bool = True,
    roots: list[str] | None = None,
) -> tuple[Path, dict[str, Any]]:
    root.mkdir(parents=True, exist_ok=True)
    write_json(root / "archive.json", archive_metadata(roots=roots))
    value = record or manifest_record(content)
    write_jsonl(root / "manifest.jsonl", [value])
    if create_file:
        target = root / Path(value["file"]["path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return root, value
