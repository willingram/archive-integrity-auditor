# Finding-code reference

Finding codes are stable public API. `error` means integrity, safety, schema, or completeness failure; `warning`
means reviewable risk or migration debt; `info` records non-failing observations.

| Family | Representative codes | Meaning |
|---|---|---|
| `input.*` | `input.hard-failure` | Audit could not safely start |
| `jsonl.*` | `jsonl.blank`, `jsonl.malformed`, `jsonl.non-object` | Line-preserving JSONL parse defect |
| `schema.*` | `schema.archive-invalid`, `schema.manifest-invalid`, `schema.index-invalid` | Published contract violation |
| `path.*` | `path.absolute`, `path.parent-traversal`, `path.escape`, `path.symlink-escape`, `path.casefold-collision` | Unsafe, escaping, or non-portable manifested path |
| `file.*` | `file.missing`, `file.not-regular`, `file.read-failed`, `file.size-mismatch`, `file.hash-mismatch` | Local byte observation failure |
| `manifest.*` | `manifest.duplicate-record-id`, `manifest.record-id-mismatch`, `manifest.related-representation-mismatch`, `manifest.related-representation-self` | Manifest identity or relationship defect |
| `duplicate.*` | `duplicate.source-url`, `duplicate.digest` | URL or byte relationship; digest equality never implies source equality |
| `inventory.*` | `inventory.orphan-source`, `inventory.stale-temporary`, `inventory.content-root-missing` | Recursive content-root discrepancy |
| `version.*` | `version.current-cardinality`, `version.link-missing`, `version.asymmetric-link`, `version.cross-identity-link`, `version.branch`, `version.cycle` | Invalid source-version graph |
| `index.*` | `index.record-id-mismatch`, `index.current-cardinality`, `index.manifest-current-absent`, `index.missing-entity-index`, `index.metadata-drift` | Profile-scoped identity, completeness, or provenance drift |
| `content.*` | `content.timeout`, `content.type-mismatch`, `content.pdf-parse-failed`, `content.pdf-page-limit`, `content.xml-not-well-formed`, `content.markup-error-page`, `content.binary-unvalidated` | Bounded structural validation result |
| `legacy.*` | `legacy.field-absent`, `legacy.representation-derived`, `legacy.original-retrieval-unknown`, `legacy.required-field-missing` | Explicit schema-v1 compatibility debt |

Use `aia explain CODE` for concise operational guidance on common codes. Every report finding also carries a title,
message, location, structured expected/actual evidence, profile/check version, identity fields, and non-mutating
remediation.
