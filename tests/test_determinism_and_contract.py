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
    target = next((producer_fixture / "documents").iterdir())
    assert target.stat().st_size == 193
    assert hashlib.sha256(target.read_bytes()).hexdigest() == ("f81af15824ee78ffb133b59e9fbd1c1c10b4cf2532da09e0a6de434b8497462d")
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
