# Release validation evidence

## 0.1.0 — 2026-07-16

The exact documented release commands completed successfully on Windows with Python 3.14:

```text
uv run ruff check .        All checks passed
uv run pytest              55 passed, 1 skipped
uv run mypy src            Success: no issues in 21 source files
uv build                   wheel and source distribution built
uv run twine check dist/*  both distributions passed
```

The one local skip is the internal/escaping symlink test because this Windows sandbox does not grant symlink creation;
the test is active on CI hosts that permit links. The remaining Windows path tests include absolute, UNC,
drive-relative, parent traversal, backslash, controls, reserved names, trailing characters, case folding, and a
sentinel proving that rejected paths are never read.

Acceptance evidence:

- All five files in the exact committed Companies House Downloader v2 fixture are asserted by relative path, byte
  count, and SHA-256. The fixture passed with one record, one file, 193 retained bytes, and zero findings. A
  same-length controlled byte mutation produced only `file.hash-mismatch`.
- Adversarial producer-name, filename-policy, content-root, and manifested-path substitutions are rejected by the
  profile's independent copies of the downloader schemas. Zeroed-but-well-formed manifest and index IDs produce
  stable-ID mismatch findings, while self, missing, asymmetric, unresolved, and cross-filing representation
  relationships are covered by recomputation tests.
- PDF page counting traverses the page tree without invoking pypdf's unbounded page-list flattening and stops on the
  configured page/node ceiling. Structural validators run in killable spawned workers; the timeout test proves that
  an over-limit worker is terminated and recorded without stopping the audit.
- A changed-source two-version chain passed; missing, cyclic, branching, asymmetric, and cross-identity variants
  produced their specific version findings.
- A read-only manual regression of the documented legacy archive verified all 302 files and 77,463,503 retained
  bytes with zero integrity/completeness errors. It emitted 778 expected compatibility warnings: 519 absent fields,
  258 representation derivations, and one explicitly unknown original retrieval time. The 302 synthetic
  `legacy-line-*` IDs are explicitly outside the v2 stable-ID contract and produced no mismatch findings; the audit
  exited 0 under the default error threshold.
- A test that replaces socket construction with an exception still passes the producer fixture and byte-compares
  every archive file before/after, demonstrating offline and non-mutating behavior.
- All exact quick-start, JSON, report, warning-threshold, expected-failure, profile, schema, and explain commands in
  the README were executed. JSON mode emitted one parseable object; durable reports were created on pass and fail.
- The wheel installed through `pip` into a new Python 3.14 virtual environment. CLI help/version, JSON profile
  listing through `python -m archive_integrity_auditor`, and a zero-finding producer-fixture audit all succeeded.
  The rebuilt wheel also reproduced the real legacy result: exit 0, 302 files, 77,463,503 bytes, zero errors, and
  778 compatibility warnings.
- Wheel and source-distribution listings contain the package, schemas, valid/invalid examples, tests (sdist), README,
  design/security/contribution documents, changelog, and MIT license. They contain no caches, local archives,
  machine-local absolute paths, or private project names.

CI grants only `contents: read`, uses checkout v7, setup-python v6, setup-uv v8.3.2, and runs lint, tests, and strict
typing with `--frozen` on Windows, Ubuntu, and macOS for Python 3.11 and 3.14. Its distribution job performs build,
Twine, required-content/residue inspection, and clean-wheel help/version/module/audit smoke checks.
