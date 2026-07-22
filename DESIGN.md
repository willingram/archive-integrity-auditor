# Design and compatibility decisions

## Distribution metadata

Wheel `METADATA` and source-distribution `PKG-INFO` must expose exactly the four canonical project links declared in
`pyproject.toml`. The distribution inspector fails closed on missing, incorrect, extra, malformed, or duplicate link
labels.

## Threat model and read-only boundary

Archive metadata, JSONL records, filenames, URLs, media declarations, version links, indexes, file types, and parser
inputs are hostile until proven otherwise. The auditor performs no network I/O and exposes no repair operation. It
opens a manifested file only after a platform-independent lexical gate, resolved-root containment proof, and
symlink-policy check. Invalid records cannot enter byte, inventory, content, or retained-byte accounting. This
two-stage path design rejects Windows path syntax even when running on POSIX and vice versa.

The rejected alternative was joining a root and manifest string and relying on the host OS. Absolute right-hand
paths, drive-relative paths, parent traversal, case collisions, and escaping symlinks make that unsafe and
non-portable.

## Phase and skip model

Phases run in dependency order: preflight/profile selection; metadata and streaming JSONL parse; record schema;
path/inventory safety; byte observations; duplicates/orphans/version chains; profile reconciliation; content
validation; deterministic reporting. A malformed record does not stop unrelated safe records. A failed prerequisite
does stop dependent work for that record, increments a named skip counter, and never manufactures success.

Filesystem observations are cached per unique safe manifest path. Summaries never re-stat or re-open a path already
known missing, unreadable, unsafe, or non-regular. Retained bytes include successfully statted unique regular files;
hashing and parser failures remain separately visible.

## Source-neutral core and profile API

The core owns JSONL mechanics, paths, filesystem observations, digest checks, generic duplicates, version graphs,
inventory, content validator dispatch, findings, policies, and reports. Profiles normalize persisted record shapes
and add source semantics through a narrow `normalize_manifest`/`reconcile` API. Companies House names, index layout,
and legacy derivations occur only inside Companies House profiles.

`auto` consults only archive metadata and documented schema markers. Archive v2 with the
`companies-house-html` adapter selects `companies-house-v2`; another declared adapter selects `generic-v2`; the
documented flat filing-history marker without archive-v2 metadata selects legacy-v1. Absence or contradiction is a
hard input failure rather than a guess.

## Companies House Downloader agreement

The consumer contract is the downloader's committed Draft 2020-12 schemas and offline compatibility fixture, copied
as an independent published contract rather than imported from its source tree. Separate Companies House archive and
manifest schemas preserve the producer's exact constants for producer name, filename policy, `documents` content root,
and single-level manifested document paths; the generic-v2 schemas remain deliberately source-neutral. The auditor
relies on archive format major 2, stable manifest/index IDs, normalized contained paths, and current identity:

`(adapter, entity_id, document_key, representation)`.

Stable IDs are recomputed from the producer's canonical JSON array encoding rather than accepted by syntax alone.
Manifest content-version IDs hash `(adapter, document_key, representation, sha256)`; index IDs hash
`(adapter, entity_id, filing_key)`; related-representation IDs hash
`(adapter, entity_id, document_key, representation)`. Related IDs must resolve to the complete symmetric set of
other manifested representations for the same adapter, entity, and filing, and may not self-reference or cross a
filing boundary.

Exactly one manifest version must be current per identity. Links must resolve uniquely, be symmetric, acyclic,
unbranched, and remain within that identity; superseded artifacts remain manifested and present. Each index
representation must match exactly one current record in the same company and representation. A URL or digest in a
different company cannot satisfy completeness. Current manifest identities absent from the latest archived index are
defects until a future contract defines an explicit source-removed state.

Manifest filing metadata is a retrieval-time snapshot. If the latest index retains the same stable source identity
but changes date, type, or exact description, the auditor reports `index.metadata-drift` as a provenance warning.
It does not mislabel drift as byte corruption or silently rewrite history.

The packaged fixture is an exact byte-for-byte copy of the producer's committed compatibility fixture. Repository
attributes force LF for persisted contract files so checkout settings cannot silently change its size, SHA-256, or
stable content-version ID. Production code has no dependency on the producer repository.

## Legacy-v1 agreement

Compatibility is deliberately honest rather than permissive. Integer schema version 1 is validated record by
record because it covered mixed shapes. Known later-added fields produce `legacy.field-absent`; representation may be
derived only from the URL format or extension and is labeled `legacy.representation-derived`. A null original
retrieval time stays null and receives `legacy.original-retrieval-unknown`; file modification time is never used.
Legacy normalized records use synthetic `legacy-line-*` locators because v1 published no canonical stable-ID
algorithm. V2 stable-ID and related-representation recomputation is therefore explicitly inapplicable to this
profile. Legacy findings default to warnings while missing byte metadata and integrity failures remain errors.

## URLs, content, and determinism

URL canonicalization lowercases scheme and host, removes fragments, sorts query pairs, and preserves all query
parameters unless a profile policy explicitly names ignorable parameters. Identical bytes are informational and do
not imply identical source identity.

PDF uses `pypdf` without active execution. Its page tree is traversed by a cycle-detecting bounded counter that stops
before pypdf can flatten an oversized tree. XML/XHTML uses the standard non-network ElementTree parser; tolerant HTML
uses `html.parser`. Declared type, signature/root, and extension evidence are compared. Unknown binary is never
called structurally valid. Size and page safeguards bound parser exposure, and every structural validator runs in a
killable subprocess with a configurable wall-clock limit. Timeout and validator exceptions become per-file findings
so the audit continues.

JSON keys and finding order are stable. Timing fields and the absolute audited root are intentionally variable and
must be normalized for byte-comparison tests. Finding codes are public API: their meanings may be extended with
evidence, but not repurposed.
