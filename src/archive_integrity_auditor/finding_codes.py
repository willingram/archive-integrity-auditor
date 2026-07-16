"""Stable public finding-code catalog used by ``aia explain``."""

from __future__ import annotations

KNOWN_FINDING_CODES = frozenset(
    {
        "content.binary-unvalidated",
        "content.encoding-failed",
        "content.html-parse-failed",
        "content.html-root-unusual",
        "content.markup-error-page",
        "content.pdf-encrypted",
        "content.pdf-encryption-mismatch",
        "content.pdf-page-count-mismatch",
        "content.pdf-page-limit",
        "content.pdf-parse-failed",
        "content.pdf-signature",
        "content.read-failed",
        "content.size-limit",
        "content.timeout",
        "content.type-mismatch",
        "content.validator-exception",
        "content.xhtml-root-mismatch",
        "content.xml-not-well-formed",
        "duplicate.digest",
        "duplicate.source-url",
        "file.hash-mismatch",
        "file.missing",
        "file.not-regular",
        "file.read-failed",
        "file.size-mismatch",
        "index.current-cardinality",
        "index.duplicate-record-id",
        "index.manifest-current-absent",
        "index.metadata-drift",
        "index.missing-entity-index",
        "index.order-invalid",
        "index.record-id-mismatch",
        "index.read-failed",
        "input.hard-failure",
        "inventory.content-root-missing",
        "inventory.orphan-source",
        "inventory.stale-temporary",
        "jsonl.blank",
        "jsonl.malformed",
        "jsonl.non-object",
        "legacy.field-absent",
        "legacy.original-retrieval-unknown",
        "legacy.representation-derived",
        "legacy.required-field-missing",
        "legacy.unsupported-record-version",
        "manifest.duplicate-record-id",
        "manifest.record-id-mismatch",
        "manifest.related-representation-cross-filing",
        "manifest.related-representation-mismatch",
        "manifest.related-representation-self",
        "manifest.related-representation-unresolved",
        "path.absolute",
        "path.casefold-collision",
        "path.control-character",
        "path.drive-relative",
        "path.empty",
        "path.escape",
        "path.invalid",
        "path.invalid-type",
        "path.normalized-collision",
        "path.not-normalized",
        "path.parent-traversal",
        "path.resolve-failed",
        "path.shared-manifest-path",
        "path.symlink-escape",
        "path.symlink-rejected",
        "path.trailing-dot-space",
        "path.windows-invalid-character",
        "path.windows-reserved-name",
        "profile.adapter-mismatch",
        "run.directory-invalid",
        "run.read-failed",
        "schema.archive-invalid",
        "schema.index-invalid",
        "schema.manifest-invalid",
        "schema.run-invalid",
        "schema.url-invalid",
        "version.asymmetric-link",
        "version.branch",
        "version.cross-identity-link",
        "version.current-cardinality",
        "version.current-has-successor",
        "version.cycle",
        "version.link-ambiguous",
        "version.link-missing",
        "version.superseded-without-successor",
    }
)

FAMILY_HELP = {
    "content": (
        "A safe structural-content observation failed, was limited, or has no registered parser.",
        "Review the declared type and exact retained bytes with a trusted format-specific tool.",
    ),
    "duplicate": (
        "Multiple records share a canonical URL or content digest.",
        "Review source identities; never infer source equivalence from matching bytes alone.",
    ),
    "file": (
        "A local retained-file existence, type, size, read, or SHA-256 check failed.",
        "Recover the exact recorded bytes from a trusted copy without silently changing the manifest.",
    ),
    "index": (
        "Archived index ordering, identity, metadata, or manifest reconciliation failed.",
        "Regenerate or restore the latest complete profile-scoped index from a trusted producer.",
    ),
    "input": (
        "The audit could not safely start from the supplied root, profile, configuration, or report destination.",
        "Correct the hard input problem and rerun; no integrity success was claimed.",
    ),
    "inventory": (
        "Recursive content-root inventory found a missing root, orphan source, or stale temporary file.",
        "Review producer state and provenance before making any manual filesystem change.",
    ),
    "jsonl": (
        "A blank, malformed, or non-object JSONL line was preserved as a line-numbered finding.",
        "Restore exactly one valid JSON object per nonblank line.",
    ),
    "legacy": (
        "The mixed schema-v1 compatibility profile found an absent, derived, unknown, or unsupported field.",
        "Preserve unknown values and record every derivation explicitly during migration.",
    ),
    "manifest": (
        "Manifest record identity is ambiguous or duplicated.",
        "Restore one stable unique content-version identity per record.",
    ),
    "path": (
        "A manifest path is unsafe, escaping, ambiguous, symlinked contrary to policy, or non-portable.",
        "Regenerate a normalized archive-relative path and never open the rejected target.",
    ),
    "profile": (
        "Persisted source metadata does not match the selected source profile.",
        "Select the correct profile or restore the producer's source identity.",
    ),
    "run": (
        "Producer run metadata is unreadable or stored at an invalid location.",
        "Restore a valid run-record directory from the producer.",
    ),
    "schema": (
        "Persisted metadata violates a published schema or URL contract.",
        "Regenerate metadata with a compatible producer; do not invent missing provenance.",
    ),
    "version": (
        "The source-version graph violates unique-current, same-identity, symmetric, ordered, or acyclic rules.",
        "Reconstruct one ordered chain from trusted producer history while retaining historical bytes.",
    ),
}


def explain_finding(code: str) -> tuple[str, str] | None:
    if code not in KNOWN_FINDING_CODES:
        return None
    return FAMILY_HELP[code.split(".", 1)[0]]
