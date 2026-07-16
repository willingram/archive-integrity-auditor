from __future__ import annotations

from pathlib import Path

import pytest
from conftest import make_generic_archive, manifest_record

from archive_integrity_auditor.engine import audit_archive
from archive_integrity_auditor.policies import Policy


def codes(state: object) -> set[str]:
    return {finding.code for finding in state.findings}  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("hostile", "expected"),
    [
        ("../sentinel.txt", "path.parent-traversal"),
        ("/etc/passwd", "path.absolute"),
        ("C:/Windows/win.ini", "path.absolute"),
        ("C:relative.txt", "path.drive-relative"),
        ("//server/share/file.pdf", "path.absolute"),
        ("documents\\file.pdf", "path.not-normalized"),
        ("documents/../sentinel.txt", "path.parent-traversal"),
        ("documents/control\u0001.pdf", "path.control-character"),
        ("", "path.empty"),
    ],
)
def test_hostile_paths_never_observed(tmp_path: Path, hostile: str, expected: str) -> None:
    sentinel = tmp_path / "sentinel.txt"
    sentinel.write_text("DO-NOT-READ", encoding="utf-8")
    record = manifest_record(b"DO-NOT-READ", path=hostile)
    archive, _ = make_generic_archive(tmp_path / "archive", record=record, create_file=False)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert expected in codes(state)
    assert state.files_examined == 0
    assert state.bytes_examined == 0
    assert sentinel.read_text(encoding="utf-8") == "DO-NOT-READ"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("documents/CON.pdf", "path.windows-reserved-name"),
        ("documents/name. ", "path.trailing-dot-space"),
    ],
)
def test_portability_hazards(tmp_path: Path, path: str, expected: str) -> None:
    record = manifest_record(b"x", path=path)
    archive, _ = make_generic_archive(tmp_path / "archive", content=b"x", record=record)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert expected in codes(state)


def test_casefold_collision_and_shared_path(tmp_path: Path) -> None:
    content = b"same"
    first = manifest_record(content, path="documents/A.bin", document_key="one")
    second = manifest_record(content, path="documents/a.bin", document_key="two")
    archive, _ = make_generic_archive(tmp_path / "archive", content=content, record=first)
    from conftest import write_jsonl

    write_jsonl(archive / "manifest.jsonl", [first, second])
    (archive / "documents" / "a.bin").write_bytes(content)
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert "path.casefold-collision" in codes(state)
    assert "duplicate.digest" in codes(state)


def test_orphan_partial_and_permitted_metadata(tmp_path: Path) -> None:
    archive, _ = make_generic_archive(tmp_path / "archive")
    (archive / "documents" / "orphan.pdf").write_bytes(b"%PDF-bogus")
    (archive / "documents" / "download.part").write_bytes(b"partial")
    state = audit_archive(archive, "generic-v2", Policy(content_validation="off"))
    assert {"inventory.orphan-source", "inventory.stale-temporary"} <= codes(state)


def test_internal_and_escaping_symlink_policy(tmp_path: Path) -> None:
    archive, record = make_generic_archive(tmp_path / "archive")
    target = archive / record["file"]["path"]
    link = archive / "documents" / "linked.bin"
    try:
        link.symlink_to(target.name)
    except OSError:
        pytest.skip("symlink creation is unavailable")
    linked = manifest_record(b"example bytes\n", path="documents/linked.bin", document_key="linked")
    from conftest import write_jsonl

    write_jsonl(archive / "manifest.jsonl", [linked])
    rejected = audit_archive(archive, "generic-v2", Policy(content_validation="off", symlink_policy="reject"))
    assert "path.symlink-rejected" in codes(rejected)
    allowed = audit_archive(
        archive,
        "generic-v2",
        Policy(content_validation="off", symlink_policy="internal-only"),
    )
    assert "path.symlink-rejected" not in codes(allowed)

    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside")
    link.unlink()
    link.symlink_to(outside)
    escaped = audit_archive(
        archive,
        "generic-v2",
        Policy(content_validation="off", symlink_policy="internal-only"),
    )
    assert "path.escape" in codes(escaped) or "path.symlink-escape" in codes(escaped)
