# Changelog

## 0.1.0 - 2026-07-16

- Initial production implementation with generic-v2, Companies House v2, and legacy-v1 profiles.
- Added hostile-path containment, streaming SHA-256, phase-aware skips, deterministic reports, content validators,
  scoped completeness, version-chain checks, packaged schemas/examples, and release validation.
- Hardened the Companies House profile to the producer's exact schemas, recomputed stable IDs and representation
  relationships, bounded PDF page-tree traversal and parser time, pinned read-only CI, and verified every fixture byte.
- Scoped canonical stable-ID and related-representation validation to v2 profiles so legacy `legacy-line-*`
  compatibility identities remain non-failing while all legacy bytes are still verified.
- Published canonical Homepage, Repository, Issues, and Changelog links in package metadata and enforced the exact
  four-link contract in built wheel and source-distribution metadata.
