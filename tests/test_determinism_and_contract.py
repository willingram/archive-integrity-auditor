from __future__ import annotations

import hashlib
import json
import socket
from datetime import UTC, datetime
from pathlib import Path

from conftest import make_generic_archive

from archive_integrity_auditor.engine import audit_archive
from archive_integrity_auditor.policies import Policy
from archive_integrity_auditor.reports import build_report, json_text


def test_producer_fixture_bytes_are_the_committed_contract(producer_fixture: Path) -> None:
    expected = {
        "archive.json": (373, "01c958919946a285b9abb84175b4bde2876a7c76f1abe41ebbd69eebba5921d2"),
        "documents/example_public_records_limited-00000000-20250101-accounts_made_up_to_31_december_2024-ixbrl.xhtml": (
            193,
            "f81af15824ee78ffb133b59e9fbd1c1c10b4cf2532da09e0a6de434b8497462d",
        ),
        "indexes/companies-house-example_public_records_limited-00000000.jsonl": (
            1500,
            "a6bd95d25ea987f943a2a08a5a0e103d72b8cb15950b327b1f945dee2d37314e",
        ),
        "manifest.jsonl": (1930, "430cc84219edecc08c4848e750578eac999517dcc2d1d07aa06f1f72c3e9c54e"),
        "runs/20250101T000000Z-example.json": (
            756,
            "8f25091cd3d4f76bfe5d8e64a0603373dc788fbbf733ef4b97d2769cc5d632e8",
        ),
    }
    actual_paths = {
        path.relative_to(producer_fixture).as_posix(): path
        for path in producer_fixture.rglob("*")
        if path.is_file()
    }
    assert set(actual_paths) == set(expected)
    for relative, (size, digest) in expected.items():
        payload = actual_paths[relative].read_bytes()
        assert len(payload) == size, relative
        assert hashlib.sha256(payload).hexdigest() == digest, relative
    record = json.loads((producer_fixture / "manifest.jsonl").read_text(encoding="utf-8"))
    assert record["record_id"] == "a99980e51a35a2e4590e3f7a29f1c348840881aab0b7db7ef74b2cb2da25aad9"


def test_deterministic_report_bytes_with_fixed_timing(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive", create_file=False)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    stamp = datetime(2025, 1, 1, tzinfo=UTC)
    first = json_text(build_report(state, stamp, stamp))
    second = json_text(build_report(state, stamp, stamp))
    assert first == second
    assert [finding.code for finding in state.findings] == sorted([finding.code for finding in state.findings])


def test_audit_is_offline_and_does_not_mutate_archive(
    copied_producer_fixture: Path,
    monkeypatch: object,
) -> None:
    before = {
        path.relative_to(copied_producer_fixture).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in copied_producer_fixture.rglob("*")
        if path.is_file()
    }

    def reject_network(*args: object, **kwargs: object) -> object:
        raise AssertionError("audit attempted network access")

    monkeypatch.setattr(socket, "socket", reject_network)  # type: ignore[attr-defined]
    state = audit_archive(copied_producer_fixture, "companies-house-v2", Policy(content_validation="safe"))
    after = {
        path.relative_to(copied_producer_fixture).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in copied_producer_fixture.rglob("*")
        if path.is_file()
    }
    assert state.findings == []
    assert after == before
