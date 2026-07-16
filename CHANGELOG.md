# Changelog

## 0.1.0 - 2026-07-16

- Initial production implementation with generic-v2, Companies House v2, and legacy-v1 profiles.
- Added hostile-path containment, streaming SHA-256, phase-aware skips, deterministic reports, content validators,
  scoped completeness, version-chain checks, packaged schemas/examples, and release validation.
- Hardened the Companies House profile to the producer's exact schemas, recomputed stable IDs and representation
  relationships, bounded PDF page-tree traversal and parser time, pinned read-only CI, and verified every fixture byte.
