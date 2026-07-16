"""Dependency-ordered, fail-closed archive audit engine."""

from __future__ import annotations

import hashlib
import multiprocessing
import stat
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any

from .models import AuditState, Finding, Location, Observation, RetainedRecord, Severity
from .paths import collision_keys, validate_manifest_path
from .policies import Policy, is_safe_content_root
from .profiles import PROFILES, Profile
from .profiles.companies_house_legacy_v1 import canonical_url
from .schema import iter_jsonl, parse_json_file, validation_errors
from .stable_ids import stable_digest
from .validators import (
    BinaryValidator,
    DetectedType,
    MarkupValidator,
    PdfValidator,
    declared_type_matches,
    detect_type,
)

HASH_BLOCK_SIZE = 1024 * 1024


class HardInputError(RuntimeError):
    """The archive cannot be safely audited."""


def audit_archive(root: Path, profile_name: str, policy: Policy) -> AuditState:
    try:
        resolved_root = root.resolve(strict=True)
    except OSError as exc:
        raise HardInputError(f"Archive root is missing or unreadable: {exc}") from exc
    if not resolved_root.is_dir():
        raise HardInputError("Archive root is not a directory")
    selected, metadata = select_profile(resolved_root, profile_name)
    profile = PROFILES[selected]
    schema_version = _schema_version(metadata, selected)
    invalid_declared_roots: list[str] = []
    if metadata is not None:
        declared_roots = metadata.get("content_roots")
        if (
            policy.content_roots == Policy().content_roots
            and isinstance(declared_roots, list)
            and all(isinstance(item, str) for item in declared_roots)
        ):
            invalid_declared_roots = [item for item in declared_roots if not is_safe_content_root(item)]
            if not invalid_declared_roots:
                policy = replace(policy, content_roots=tuple(declared_roots))
    state = AuditState(str(resolved_root), selected, schema_version, policy.to_dict())
    if invalid_declared_roots:
        state.add(
            Finding(
                "schema.archive-invalid",
                "error",
                "Unsafe declared content root",
                "Content roots must be portable single path components before they can influence inventory traversal.",
                Location("archive.json", field="content_roots"),
                expected="portable top-level directory names",
                actual=invalid_declared_roots,
                profile=selected,
                remediation="Replace unsafe content roots at the producer; the auditor used its configured roots.",
            )
        )

    if selected != "companies-house-legacy-v1":
        if metadata is None:
            raise HardInputError("archive.json is required for archive format v2")
        archive_schema = "archive-companies-house-v2" if selected == "companies-house-v2" else "archive-v2"
        for field, message in validation_errors(archive_schema, metadata):
            state.add(
                Finding(
                    "schema.archive-invalid",
                    "error",
                    "Archive metadata schema violation",
                    message,
                    Location("archive.json", field=field),
                    profile=selected,
                    remediation="Regenerate archive metadata with a compatible v2 producer.",
                )
            )

    manifest_path = resolved_root / "manifest.jsonl"
    if not manifest_path.is_file():
        raise HardInputError("Required manifest.jsonl is missing or not a regular file")
    _load_manifest(manifest_path, profile, state)
    _validate_run_records(resolved_root, state)
    _check_record_ids(state)
    if selected in {"generic-v2", "companies-house-v2"}:
        _check_stable_identifiers(state)
    else:
        state.skip("v2 stable identifier checks not applicable to legacy-v1", len(state.records))
    safe_paths = _validate_paths(resolved_root, state.records, state, policy)
    _check_files(state.records, safe_paths, state, policy)
    _check_duplicates(state.records, state, policy)
    _check_versions(state.records, state)
    _inventory(resolved_root, safe_paths, state, policy)
    profile.reconcile(resolved_root, state.records, state, policy)
    _content_validate(state.records, safe_paths, state, policy)
    state.findings.sort(key=Finding.sort_key)
    return state


def select_profile(root: Path, requested: str) -> tuple[str, dict[str, Any] | None]:
    if requested not in {"auto", *PROFILES}:
        raise HardInputError(f"Unsupported profile: {requested}")
    metadata_path = root / "archive.json"
    metadata: dict[str, Any] | None = None
    if metadata_path.exists():
        if not metadata_path.is_file():
            raise HardInputError("archive.json is not a regular file")
        try:
            metadata = parse_json_file(metadata_path)
        except (OSError, ValueError) as exc:
            raise HardInputError(f"Cannot parse archive.json: {exc}") from exc
        version = metadata.get("format_version")
        if not isinstance(version, dict) or not isinstance(version.get("major"), int):
            raise HardInputError("archive.json has no valid format_version.major")
        if version["major"] != 2:
            raise HardInputError(f"Unsupported archive format major version: {version['major']}")
        if version.get("minor") != 0:
            raise HardInputError(f"Unsupported archive format minor version: {version.get('minor')!r}")
        schema_version = metadata.get("schema_version")
        if not isinstance(schema_version, str) or not schema_version.startswith("2."):
            raise HardInputError(f"Unsupported archive schema version: {schema_version!r}")
    legacy_files = list(root.glob("filing-history-*.jsonl"))
    legacy_markers = bool(legacy_files) and not metadata_path.exists()
    if requested == "auto":
        if metadata is not None:
            if legacy_files:
                raise HardInputError("Profile auto-detection is ambiguous between v2 metadata and legacy indexes")
            adapters = metadata.get("source_adapters")
            if isinstance(adapters, list) and "companies-house-html" in adapters:
                return "companies-house-v2", metadata
            if isinstance(adapters, list) and adapters:
                return "generic-v2", metadata
            raise HardInputError("Archive metadata does not identify a supported source profile")
        if legacy_markers:
            return "companies-house-legacy-v1", None
        raise HardInputError("Profile auto-detection is ambiguous; select a profile explicitly")
    if requested.endswith("v2") and metadata is None:
        raise HardInputError(f"Profile {requested} requires archive.json format v2 metadata")
    if requested == "companies-house-legacy-v1" and metadata is not None:
        raise HardInputError("Legacy-v1 profile cannot audit an archive declaring format v2")
    if requested == "companies-house-v2" and metadata is not None:
        adapters = metadata.get("source_adapters")
        if not isinstance(adapters, list) or "companies-house-html" not in adapters:
            raise HardInputError("Archive does not declare the companies-house-html adapter")
    return requested, metadata


def _schema_version(metadata: dict[str, Any] | None, selected: str) -> str:
    if selected == "companies-house-legacy-v1":
        return "1"
    value = metadata.get("schema_version") if metadata else None
    return value if isinstance(value, str) else "unknown"


def _load_manifest(path: Path, profile: Profile, state: AuditState) -> None:
    try:
        for event in iter_jsonl(path):
            if event.value is None:
                state.add(
                    Finding(
                        f"jsonl.{event.kind}",
                        "error",
                        "Invalid manifest JSONL record",
                        event.message or "Invalid JSONL record.",
                        Location("manifest.jsonl", event.line),
                        profile=state.profile,
                        remediation="Restore one valid JSON object per nonblank line.",
                    )
                )
                continue
            if profile.manifest_schema:
                record_version = event.value.get("schema_version")
                if not isinstance(record_version, str) or not record_version.startswith("2."):
                    raise HardInputError(f"manifest.jsonl line {event.line}: unsupported schema version {record_version!r}")
            errors = validation_errors(profile.manifest_schema, event.value) if profile.manifest_schema else []
            for field, message in errors:
                state.add(
                    Finding(
                        "schema.manifest-invalid",
                        "error",
                        "Manifest schema violation",
                        message,
                        Location("manifest.jsonl", event.line, field),
                        record_id=_string(event.value.get("record_id")),
                        profile=state.profile,
                        remediation="Correct the producer contract; do not infer missing provenance.",
                    )
                )
            record = profile.normalize_manifest(event.value, event.line, state)
            if record is not None:
                state.records.append(record)
    except (OSError, UnicodeError) as exc:
        raise HardInputError(f"Manifest is unreadable: {exc}") from exc


def _check_record_ids(state: AuditState) -> None:
    occurrences: dict[str, list[RetainedRecord]] = defaultdict(list)
    for record in state.records:
        occurrences[record.record_id].append(record)
    for record_id, records in occurrences.items():
        if len(records) <= 1:
            continue
        for record in records:
            state.add(
                Finding(
                    "manifest.duplicate-record-id",
                    "error",
                    "Duplicate manifest record ID",
                    f"Record ID occurs {len(records)} times; no record was allowed to overwrite another.",
                    Location("manifest.jsonl", record.line, "record_id"),
                    record_id,
                    record.document_key,
                    record.entity_id,
                    expected=1,
                    actual=len(records),
                    profile=state.profile,
                    remediation="Assign one stable unique content-version ID per manifest record.",
                )
            )


def _check_stable_identifiers(state: AuditState) -> None:
    """Recompute content-version IDs and cross-record representation identities."""

    identities: dict[int, tuple[str, str, str, str, str, str]] = {}
    digest_groups: dict[str, set[tuple[str, str, str, str, str]]] = defaultdict(set)
    filing_groups: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for record in state.records:
        if not (
            record.adapter
            and record.entity_id
            and record.filing_key
            and record.document_key
            and record.representation
            and record.sha256
        ):
            state.skip("stable identifier recomputation skipped for invalid source fields")
            continue
        adapter = record.adapter
        entity_id = record.entity_id
        filing_key = record.filing_key
        document_key = record.document_key
        representation = record.representation
        sha256 = record.sha256
        expected_record_id = stable_digest(adapter, document_key, representation, sha256)
        if record.record_id != expected_record_id:
            state.add(
                Finding(
                    "manifest.record-id-mismatch",
                    "error",
                    "Manifest stable identifier mismatch",
                    "The manifest record ID does not match its canonical content-version identity.",
                    Location("manifest.jsonl", record.line, "record_id"),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected=expected_record_id,
                    actual=record.record_id,
                    profile=state.profile,
                    remediation="Restore the producer-generated record ID; do not bless a substituted value.",
                )
            )
        representation_id = stable_digest(adapter, entity_id, document_key, representation)
        identity_key = (adapter, entity_id, filing_key, document_key, representation, representation_id)
        identities[id(record)] = identity_key
        digest_groups[representation_id].add(identity_key[:5])
        filing_groups[(adapter, entity_id, filing_key)].add(representation_id)

    for record in state.records:
        stored_identity = identities.get(id(record))
        if stored_identity is None:
            continue
        adapter, entity_id, filing_key, _document_key, _representation, own_id = stored_identity
        raw_related = record.raw.get("related_representation_ids")
        if not isinstance(raw_related, list) or not all(isinstance(value, str) for value in raw_related):
            continue
        actual = set(raw_related)
        if own_id in actual:
            state.add(
                Finding(
                    "manifest.related-representation-self",
                    "error",
                    "Related representation self-reference",
                    "A record names its own stable source-representation identity as related.",
                    Location("manifest.jsonl", record.line, "related_representation_ids"),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    actual=own_id,
                    profile=state.profile,
                    remediation="Remove the self-reference and regenerate relationships from the source filing.",
                )
            )
        for related_id in sorted(actual):
            targets = digest_groups.get(related_id, set())
            if not targets:
                state.add(
                    Finding(
                        "manifest.related-representation-unresolved",
                        "error",
                        "Related representation is unresolved",
                        "No manifested source representation has the referenced stable identity.",
                        Location("manifest.jsonl", record.line, "related_representation_ids"),
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        expected="stable identity of a manifested representation",
                        actual=related_id,
                        profile=state.profile,
                        remediation="Restore the related representation or remove the invalid relationship at the producer.",
                    )
                )
            elif any(target[:3] != (adapter, entity_id, filing_key) for target in targets):
                state.add(
                    Finding(
                        "manifest.related-representation-cross-filing",
                        "error",
                        "Related representation crosses filing identity",
                        "A related representation resolves outside this adapter, entity, and filing.",
                        Location("manifest.jsonl", record.line, "related_representation_ids"),
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        expected=(adapter, entity_id, filing_key),
                        actual=sorted(target[:3] for target in targets),
                        profile=state.profile,
                        remediation="Regenerate relationships from representations belonging to the same source filing.",
                    )
                )
        expected = filing_groups[(adapter, entity_id, filing_key)] - {own_id}
        if actual != expected:
            state.add(
                Finding(
                    "manifest.related-representation-mismatch",
                    "error",
                    "Related representation set mismatch",
                    "The relationship set is not the complete set of other manifested identities for this filing.",
                    Location("manifest.jsonl", record.line, "related_representation_ids"),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected=sorted(expected),
                    actual=sorted(actual),
                    profile=state.profile,
                    remediation="Regenerate symmetric relationships from all representations in the source filing.",
                )
            )


def _validate_run_records(root: Path, state: AuditState) -> None:
    run_dir = root / "runs"
    if not run_dir.exists():
        return
    if not run_dir.is_dir():
        state.add(
            Finding(
                "run.directory-invalid",
                "error",
                "Run metadata location is not a directory",
                "The archive's runs entry must be a directory when present.",
                Location("runs"),
                profile=state.profile,
                remediation="Restore the producer's run-record directory.",
            )
        )
        return
    for path in sorted(run_dir.glob("*.json"), key=lambda item: item.name.casefold()):
        relative = path.relative_to(root).as_posix()
        try:
            value = parse_json_file(path)
        except (OSError, ValueError) as exc:
            state.add(
                Finding(
                    "run.read-failed",
                    "error",
                    "Run record could not be parsed",
                    str(exc),
                    Location(relative),
                    profile=state.profile,
                    remediation="Restore a valid producer run record.",
                )
            )
            continue
        for field, message in validation_errors("run-v2", value):
            state.add(
                Finding(
                    "schema.run-invalid",
                    "error",
                    "Run-record schema violation",
                    message,
                    Location(relative, field=field),
                    profile=state.profile,
                    remediation="Regenerate run metadata with a compatible v2 producer.",
                )
            )


def _validate_paths(
    root: Path,
    records: list[RetainedRecord],
    state: AuditState,
    policy: Policy,
) -> dict[int, Path]:
    safe: dict[int, Path] = {}
    exact: dict[str, list[RetainedRecord]] = defaultdict(list)
    normalized: dict[str, set[str]] = defaultdict(set)
    casefolded: dict[str, set[str]] = defaultdict(set)
    for record in records:
        decision = validate_manifest_path(root, record.path, policy.symlink_policy)
        if not decision.safe or decision.absolute_path is None:
            state.add(
                Finding(
                    decision.code or "path.invalid",
                    "error",
                    "Unsafe manifest path",
                    decision.message or "Manifest path failed safety validation.",
                    Location("manifest.jsonl", record.line, "file.path"),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected="normalized path contained by the archive root",
                    actual=record.path,
                    profile=state.profile,
                    remediation="Replace the manifest path with a normalized archive-relative path.",
                )
            )
            state.skip("unsafe manifest path")
            continue
        safe[id(record)] = decision.absolute_path
        assert record.path is not None
        raw, norm, fold = collision_keys(record.path)
        exact[raw].append(record)
        normalized[norm].add(raw)
        casefolded[fold].add(raw)
        for code in decision.portability_codes:
            state.add(
                Finding(
                    code,
                    "error",
                    "Non-portable archive path",
                    "The path is unsafe or ambiguous on common Windows filesystems.",
                    Location("manifest.jsonl", record.line, "file.path"),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    actual=record.path,
                    profile=state.profile,
                    remediation="Rename through the producer using a portable deterministic filename.",
                )
            )
    for _raw, matches in exact.items():
        if len(matches) > 1:
            for record in matches:
                state.add(
                    Finding(
                        "path.shared-manifest-path",
                        "error",
                        "Manifest path is shared",
                        f"The same retained path is referenced by {len(matches)} manifest records.",
                        Location("manifest.jsonl", record.line, "file.path"),
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        expected=1,
                        actual=len(matches),
                        profile=state.profile,
                        remediation="Retain each source version at its own unambiguous path.",
                    )
                )
    _add_collisions(normalized, "path.normalized-collision", state)
    _add_collisions(casefolded, "path.casefold-collision", state)
    return safe


def _add_collisions(groups: dict[str, set[str]], code: str, state: AuditState) -> None:
    for values in groups.values():
        if len(values) > 1:
            state.add(
                Finding(
                    code,
                    "error",
                    "Manifest paths collide",
                    "Distinct manifest paths collide after normalization or case folding.",
                    Location("manifest.jsonl", field="file.path"),
                    expected="unique portable paths",
                    actual=sorted(values),
                    profile=state.profile,
                    remediation="Rename colliding files through the producer and update their manifest records.",
                )
            )


def _check_files(
    records: list[RetainedRecord],
    safe_paths: dict[int, Path],
    state: AuditState,
    policy: Policy,
) -> None:
    unique: dict[str, Path] = {}
    for record in records:
        path = safe_paths.get(id(record))
        if path is not None and record.path is not None:
            unique.setdefault(record.path, path)
    with ThreadPoolExecutor(max_workers=policy.jobs, thread_name_prefix="aia-hash") as executor:
        observations = list(executor.map(lambda item: _observe_file(*item), sorted(unique.items())))
    state.observations = {observation.path: observation for observation in observations}
    state.retained_bytes = sum(
        observation.size_bytes or 0 for observation in observations if observation.exists and observation.regular
    )
    state.retained_byte_exclusions = sum(not (observation.exists and observation.regular) for observation in observations)
    state.files_examined = sum(observation.sha256 is not None for observation in observations)
    state.bytes_examined = sum(observation.size_bytes or 0 for observation in observations if observation.sha256 is not None)
    for record in records:
        if record.path is None or id(record) not in safe_paths:
            continue
        observation = state.observations[record.path]
        location = Location(record.path, record.line)
        if not observation.exists:
            state.add(
                Finding(
                    "file.missing",
                    "error",
                    "Manifested file is missing",
                    "No filesystem entry exists at the retained path.",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected="regular file",
                    actual="missing",
                    profile=state.profile,
                    remediation="Restore the exact retained bytes from a trusted copy.",
                )
            )
            state.skip("hash/content checks skipped for missing file", 2)
            continue
        if not observation.regular:
            state.add(
                Finding(
                    "file.not-regular",
                    "error",
                    "Manifest target is not a regular file",
                    "Directories, devices, sockets, and other non-regular targets are forbidden.",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected="regular file",
                    actual="non-regular filesystem entry",
                    profile=state.profile,
                    remediation="Restore a regular retained document at this path.",
                )
            )
            state.skip("hash/content checks skipped for non-regular target", 2)
            continue
        if observation.read_error:
            state.add(
                Finding(
                    "file.read-failed",
                    "error",
                    "Retained file could not be read",
                    observation.read_error,
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    profile=state.profile,
                    remediation="Restore readable permissions or recover the file from a trusted copy.",
                )
            )
            state.skip("hash/content checks skipped after read failure", 2)
            continue
        if record.size_bytes is not None and observation.size_bytes != record.size_bytes:
            state.add(
                Finding(
                    "file.size-mismatch",
                    "error",
                    "Retained file size mismatch",
                    "The statted byte count differs from the manifest.",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected=record.size_bytes,
                    actual=observation.size_bytes,
                    profile=state.profile,
                    remediation="Recover the exact recorded bytes; do not update the manifest to bless unexplained data.",
                )
            )
        if record.sha256 is not None and observation.sha256 != record.sha256.casefold():
            state.add(
                Finding(
                    "file.hash-mismatch",
                    "error",
                    "SHA-256 digest mismatch",
                    "The streamed SHA-256 digest differs from the manifest.",
                    location,
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected=record.sha256.casefold(),
                    actual=observation.sha256,
                    profile=state.profile,
                    remediation="Recover the exact recorded bytes and investigate local or upstream change.",
                )
            )


def _observe_file(relative: str, path: Path) -> Observation:
    try:
        metadata = path.stat()
    except FileNotFoundError:
        return Observation(relative, str(path), False, False)
    except OSError as exc:
        return Observation(relative, str(path), True, False, read_error=f"stat failed: {exc}")
    if not stat.S_ISREG(metadata.st_mode):
        return Observation(relative, str(path), True, False)
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(HASH_BLOCK_SIZE), b""):
                digest.update(block)
    except OSError as exc:
        return Observation(relative, str(path), True, True, metadata.st_size, read_error=str(exc))
    return Observation(relative, str(path), True, True, metadata.st_size, digest.hexdigest())


def _check_duplicates(records: list[RetainedRecord], state: AuditState, policy: Policy) -> None:
    urls: dict[str, list[RetainedRecord]] = defaultdict(list)
    digests: dict[str, list[RetainedRecord]] = defaultdict(list)
    for record in records:
        if record.requested_url:
            urls[canonical_url(record.requested_url, policy)].append(record)
        if record.sha256:
            digests[record.sha256.casefold()].append(record)
    for url, matches in urls.items():
        current = [record for record in matches if record.version_status == "current"]
        identities = {record.identity for record in current}
        if len(current) > 1:
            severity: Severity = "error" if len(identities) == 1 else "warning"
            state.add(
                Finding(
                    "duplicate.source-url",
                    severity,
                    "Canonical source URL is duplicated",
                    "Canonicalization lowercases scheme/host, sorts query pairs, preserves meaningful parameters, "
                    "and removes fragments.",
                    source_key=url,
                    expected=1,
                    actual=len(current),
                    profile=state.profile,
                    remediation="Review source identities; do not merge records merely because URLs match.",
                )
            )
    for digest, matches in digests.items():
        paths = {record.path for record in matches}
        if len(paths) > 1:
            state.add(
                Finding(
                    "duplicate.digest",
                    "info",
                    "Multiple retained paths have identical bytes",
                    "Matching digests are informational and do not establish matching source identity.",
                    source_key=digest,
                    expected="independent source identity",
                    actual=len(paths),
                    profile=state.profile,
                    remediation="No action is required unless source metadata makes the duplication contradictory.",
                )
            )


def _check_versions(records: list[RetainedRecord], state: AuditState) -> None:
    by_id: dict[str, list[RetainedRecord]] = defaultdict(list)
    by_identity: dict[tuple[Any, ...], list[RetainedRecord]] = defaultdict(list)
    for record in records:
        by_id[record.record_id].append(record)
        by_identity[record.identity].append(record)
    for identity, chain in by_identity.items():
        current = [record for record in chain if record.version_status == "current"]
        if len(current) != 1:
            state.add(
                Finding(
                    "version.current-cardinality",
                    "error",
                    "Source identity has wrong current-version cardinality",
                    "Exactly one version must be current for each source identity and representation.",
                    source_key=str(identity[2]),
                    entity_id=identity[1],
                    expected=1,
                    actual=len(current),
                    profile=state.profile,
                    remediation="Repair producer metadata while retaining every historical version.",
                )
            )
        inbound: Counter[str] = Counter()
        children: Counter[str] = Counter()
        for record in chain:
            if record.successor_id:
                inbound[record.successor_id] += 1
                _check_link(record, record.successor_id, "successor", by_id, state)
            if record.predecessor_id:
                children[record.predecessor_id] += 1
                _check_link(record, record.predecessor_id, "predecessor", by_id, state)
            if record.version_status == "current" and record.successor_id is not None:
                _version_finding("version.current-has-successor", record, state)
            if record.version_status == "superseded" and record.successor_id is None:
                _version_finding("version.superseded-without-successor", record, state)
        for target, count in inbound.items():
            if count > 1:
                state.add(
                    Finding(
                        "version.branch",
                        "error",
                        "Version chain branches",
                        "More than one record links to the same successor.",
                        record_id=target,
                        source_key=str(identity[2]),
                        entity_id=identity[1],
                        expected=1,
                        actual=count,
                        profile=state.profile,
                        remediation="Reconstruct a single ordered chain from trusted producer history.",
                    )
                )
        for parent, count in children.items():
            if count > 1:
                state.add(
                    Finding(
                        "version.branch",
                        "error",
                        "Version chain branches",
                        "More than one version names the same predecessor.",
                        record_id=parent,
                        source_key=str(identity[2]),
                        entity_id=identity[1],
                        expected=1,
                        actual=count,
                        profile=state.profile,
                        remediation="Reconstruct a single ordered chain from trusted producer history.",
                    )
                )
        _detect_cycles(chain, by_id, state)


def _check_link(
    record: RetainedRecord,
    linked_id: str,
    relation: str,
    by_id: dict[str, list[RetainedRecord]],
    state: AuditState,
) -> None:
    targets = by_id.get(linked_id, [])
    if len(targets) != 1:
        state.add(
            Finding(
                "version.link-missing" if not targets else "version.link-ambiguous",
                "error",
                "Version link cannot be resolved uniquely",
                f"The {relation} link resolves to {len(targets)} records.",
                Location("manifest.jsonl", record.line, f"version.{relation}_record_id"),
                record.record_id,
                record.document_key,
                record.entity_id,
                expected=1,
                actual=len(targets),
                profile=state.profile,
                remediation="Restore one same-identity linked version and symmetric links.",
            )
        )
        return
    target = targets[0]
    if target.identity != record.identity:
        _version_finding("version.cross-identity-link", record, state, actual=target.identity)
    reciprocal = target.predecessor_id if relation == "successor" else target.successor_id
    if reciprocal != record.record_id:
        _version_finding("version.asymmetric-link", record, state, expected=record.record_id, actual=reciprocal)


def _detect_cycles(
    chain: list[RetainedRecord],
    by_id: dict[str, list[RetainedRecord]],
    state: AuditState,
) -> None:
    for origin in chain:
        seen: set[str] = set()
        cursor = origin
        while cursor.successor_id:
            if cursor.record_id in seen:
                _version_finding("version.cycle", origin, state)
                break
            seen.add(cursor.record_id)
            targets = by_id.get(cursor.successor_id, [])
            if len(targets) != 1 or targets[0].identity != origin.identity:
                break
            cursor = targets[0]


def _version_finding(
    code: str,
    record: RetainedRecord,
    state: AuditState,
    expected: Any = None,
    actual: Any = None,
) -> None:
    state.add(
        Finding(
            code,
            "error",
            "Invalid version chain",
            "The version state or link violates the single ordered same-identity chain contract.",
            Location("manifest.jsonl", record.line, "version"),
            record.record_id,
            record.document_key,
            record.entity_id,
            expected=expected,
            actual=actual,
            profile=state.profile,
            remediation="Reconstruct links from trusted producer history without deleting historical files.",
        )
    )


def _inventory(root: Path, safe_paths: dict[int, Path], state: AuditState, policy: Policy) -> None:
    manifested = {record.path for record in state.records if record.path is not None and id(record) in safe_paths}
    roots = (".",) if state.profile == "companies-house-legacy-v1" else policy.content_roots
    for relative_root in roots:
        decision = validate_manifest_path(root, relative_root, policy.symlink_policy) if relative_root != "." else None
        content_root = root if relative_root == "." else (decision.absolute_path if decision and decision.safe else None)
        if content_root is None or not content_root.exists():
            state.add(
                Finding(
                    "inventory.content-root-missing",
                    "error",
                    "Content root missing",
                    f"Configured content root {relative_root!r} is missing or unsafe.",
                    Location(relative_root),
                    profile=state.profile,
                    remediation="Restore the declared content root below the archive.",
                )
            )
            continue
        for path in sorted(content_root.rglob("*"), key=lambda item: item.as_posix().casefold()):
            if path.is_symlink() and policy.symlink_policy == "reject":
                continue
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if relative in manifested:
                continue
            if relative_root == "." and (
                path.name in policy.permitted_metadata_names
                or path.name.startswith("filing-history-")
                or relative.startswith(("indexes/", "runs/"))
            ):
                continue
            suffix = path.suffix.casefold()
            if suffix in policy.permitted_temp_suffixes:
                state.add(
                    Finding(
                        "inventory.stale-temporary",
                        "warning",
                        "Stale temporary file",
                        "An unmanifested partial, temporary, or lock-like file remains in a content root.",
                        Location(relative),
                        profile=state.profile,
                        remediation="Review producer state before removing the file manually.",
                    )
                )
            elif suffix in policy.source_extensions and policy.orphan_policy != "ignore":
                state.add(
                    Finding(
                        "inventory.orphan-source",
                        policy.orphan_policy,
                        "Source-like file absent from manifest",
                        "A source-like file under a content root has no safe manifest record.",
                        Location(relative),
                        profile=state.profile,
                        remediation="Recover the missing manifest provenance or review the orphan manually.",
                    )
                )


def _content_validate(
    records: list[RetainedRecord],
    safe_paths: dict[int, Path],
    state: AuditState,
    policy: Policy,
) -> None:
    if policy.content_validation == "off":
        state.skip("content validation disabled", len(records))
        return
    for record in records:
        if record.path is None or id(record) not in safe_paths:
            continue
        observation = state.observations.get(record.path)
        if not observation or not observation.regular or observation.read_error or observation.sha256 is None:
            continue
        if observation.size_bytes is not None and observation.size_bytes > policy.max_content_bytes:
            state.add(
                Finding(
                    "content.size-limit",
                    "warning",
                    "Content validation size safeguard",
                    "Structural parsing was skipped because the file exceeds the configured byte limit.",
                    Location(record.path, record.line),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected=f"at most {policy.max_content_bytes} bytes",
                    actual=observation.size_bytes,
                    profile=state.profile,
                    remediation="Raise the limit only after reviewing resource and trust risks.",
                )
            )
            state.skip("content size safeguard")
            continue
        detected = detect_type(safe_paths[id(record)])
        extension_type = _extension_media_type(record.path)
        type_disagreement = record.media_type and not declared_type_matches(record.media_type, detected.media_type)
        extension_disagreement = extension_type and not declared_type_matches(extension_type, detected.media_type)
        if type_disagreement or extension_disagreement:
            state.add(
                Finding(
                    "content.type-mismatch",
                    "error",
                    "Declared and detected media types disagree",
                    "Declared media type does not match the file signature/root observation.",
                    Location(record.path, record.line, "file.media_type"),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    expected={"declared": record.media_type, "extension": extension_type},
                    actual={"detected": detected.media_type, "signature": detected.signature},
                    profile=state.profile,
                    remediation="Recover the intended representation or correct producer metadata from evidence.",
                )
            )
        selected_type = record.media_type or detected.media_type
        try:
            result = _run_validator(
                safe_paths[id(record)],
                record,
                detected,
                selected_type,
                policy,
                state.profile,
            )
            if result is None:
                state.add(
                    Finding(
                        "content.timeout",
                        "warning",
                        "Content validation time safeguard",
                        "Structural parsing exceeded the configured wall-clock limit and was terminated.",
                        Location(record.path, record.line),
                        record.record_id,
                        record.document_key,
                        record.entity_id,
                        expected=f"complete within {policy.content_timeout_seconds:g} seconds",
                        actual="worker terminated at timeout",
                        profile=state.profile,
                        remediation="Inspect the artifact in an isolated tool before raising the timeout.",
                    )
                )
                state.skip("content time safeguard")
            else:
                state.findings.extend(result)
        except Exception as exc:  # noqa: BLE001 - validator isolation is a hard product requirement
            state.add(
                Finding(
                    "content.validator-exception",
                    "error",
                    "Content validator failed safely",
                    f"{type(exc).__name__}: {exc}",
                    Location(record.path, record.line),
                    record.record_id,
                    record.document_key,
                    record.entity_id,
                    profile=state.profile,
                    remediation="Report the artifact and parser version; continue auditing other files.",
                )
            )


def _run_validator(
    path: Path,
    record: RetainedRecord,
    detected: DetectedType,
    selected_type: str | None,
    policy: Policy,
    profile: str,
) -> list[Finding] | None:
    context = multiprocessing.get_context("spawn")
    receiving, sending = context.Pipe(duplex=False)
    process = context.Process(
        target=_validator_worker,
        args=(sending, path, record, detected, selected_type, policy, profile),
        daemon=True,
    )
    try:
        process.start()
        sending.close()
        process.join(policy.content_timeout_seconds)
        if process.is_alive():
            process.terminate()
            process.join()
            return None
        if not receiving.poll():
            raise RuntimeError(f"content validator worker exited with code {process.exitcode} without a result")
        status, payload = receiving.recv()
        if status == "error":
            raise RuntimeError(str(payload))
        if not isinstance(payload, list) or not all(isinstance(item, Finding) for item in payload):
            raise RuntimeError("content validator worker returned an invalid result")
        return payload
    finally:
        sending.close()
        receiving.close()
        if process.is_alive():
            process.terminate()
            process.join()


def _validator_worker(
    connection: Connection,
    path: Path,
    record: RetainedRecord,
    detected: DetectedType,
    selected_type: str | None,
    policy: Policy,
    profile: str,
) -> None:
    try:
        markup = MarkupValidator()
        validator = (
            PdfValidator()
            if selected_type == "application/pdf"
            else markup
            if selected_type in markup.media_types
            else BinaryValidator()
        )
        connection.send(("ok", validator.validate(path, record, detected, policy, profile)))
    except BaseException as exc:  # noqa: BLE001 - worker must serialize every parser failure
        connection.send(("error", f"{type(exc).__name__}: {exc}"))
    finally:
        connection.close()


def _string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _extension_media_type(path: str) -> str | None:
    suffix = Path(path).suffix.casefold()
    return {
        ".pdf": "application/pdf",
        ".xhtml": "application/xhtml+xml",
        ".xml": "application/xml",
        ".html": "text/html",
        ".htm": "text/html",
    }.get(suffix)
