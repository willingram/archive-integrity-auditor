# Archive Integrity Auditor

Archive Integrity Auditor (`aia`) is a deterministic, offline-first, read-only CLI for manifested document
archives. It checks metadata and JSONL structure, hostile paths, local bytes, duplicates, orphans, source-version
chains, profile-specific index completeness, and safe format structure. It never downloads, repairs, deletes,
renames, or quarantines archive content.

An audit proves **local integrity** against recorded hashes and sizes. The Companies House profile can additionally
prove **index-relative completeness** against archived filing indexes. Neither result proves **live-source
freshness** because the tool never contacts Companies House or any other network source.

## Install

Python 3.11 or newer is required.

With `uv` for development:

```sh
uv sync --extra dev
uv run aia --version
```

With `pip` on Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
aia --version
```

With `pip` on macOS, Linux, or WSL:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
aia --version
```

The long command `archive-integrity-auditor` and module invocation `python -m archive_integrity_auditor` are
equivalent to `aia`.

## Quick start

Audit the packaged Companies House v2 example (a passing, offline producer-contract fixture):

```sh
uv run aia audit examples/companies-house-v2 --profile auto --content-validation safe
```

Write durable Markdown and JSON reports:

```sh
uv run aia audit examples/companies-house-v2 --report-dir build/example-report
```

Emit exactly one JSON object to stdout:

```sh
uv run aia audit examples/companies-house-v2 --format json --content-validation off
```

The intentionally invalid example returns exit code 1 and reports `file.missing`:

```sh
uv run aia audit examples/invalid-missing-file --profile generic-v2 --content-validation off
```

Treat warnings as failures:

```sh
uv run aia audit examples/companies-house-v2 --config examples/warning-policy.toml
uv run aia audit examples/companies-house-v2 --config examples/warning-policy.toml --fail-on warning
```

The first warning-policy command reports `content.size-limit` but passes under the default error threshold; the
second returns exit code 1 because warnings are strict failures.

List profiles and inspect a published schema:

```sh
uv run aia profiles
uv run aia schema --profile generic-v2 --output build/manifest-v2.schema.json
uv run aia explain file.hash-mismatch
```

## Profiles and formats

- `generic-v2` checks the published v2 archive, manifest, files, versions, content roots, and metadata. It has no
  registry-specific completeness claims.
- `companies-house-v2` enforces the Companies House Downloader's exact committed archive and manifest schemas, then
  adds company-, document-key-, and representation-scoped reconciliation against the latest archived filing indexes.
  Stable manifest/index IDs and related-representation relationships are recomputed. There is no package or source
  dependency on the downloader.
- `companies-house-legacy-v1` audits the documented flat schema-v1 archive. It accepts only known compatibility
  shapes, checks all safe local bytes, and reports missing or derived fields as `legacy.*` migration debt.
- `auto` reads only `archive.json` and documented schema markers. Ambiguous or unsupported input is a hard failure;
  it never guesses between incompatible profiles.

Archive and report JSON Schemas are in [`schemas/`](schemas/). Finding codes are documented in
[`docs/FINDINGS.md`](docs/FINDINGS.md), and the profile/compatibility design is in [`DESIGN.md`](DESIGN.md).

## Policy configuration

Configuration is strict TOML. Unknown tables or keys are rejected so misspellings cannot silently weaken checks.
CLI options override the file.

```toml
[policy]
content_roots = ["documents"]
source_extensions = [".pdf", ".xhtml", ".html", ".xml", ".bin"]
orphan_policy = "error"
symlink_policy = "reject"
content_validation = "safe"
max_content_bytes = 100000000
max_pdf_pages = 10000
content_timeout_seconds = 10.0
fail_on = "error"
jobs = 2
ignored_url_query_parameters = []
```

Use `--orphan-policy warning|ignore`, `--symlink-policy internal-only`, `--content-validation off|safe|full`,
`--fail-on warning`, and `--jobs N` as explicit overrides. URL query parameters are preserved by default; a
profile-specific policy may ignore named parameters only when their semantics are documented.

## Threat model and offline behavior

Manifest paths are untrusted. The auditor lexically rejects empty, absolute, UNC, drive-relative, backslash,
parent-traversing, control-character, and non-normalized paths before filesystem access. It then resolves the path,
proves containment below the archive root, enforces the configured symlink policy, rejects non-regular targets,
and detects exact, normalized, case-folded, reserved-name, and trailing-dot/space collisions. A rejected record is
never opened, hashed, inventoried as verified, or counted in retained bytes.

The tool performs no network calls. Safe content validation does not execute active content or load external
resources. Parser exceptions become findings so one hostile artifact cannot suppress the rest of the report.
Size/page limits and a killable per-file parser timeout bound structural parsing, while hashing always streams
fixed-size blocks. See [`SECURITY.md`](SECURITY.md).

## Reports and exits

Findings are ordered by severity, code, record/source key, path, and location. JSON stdout contains exactly one
object; diagnostics use stderr. `--report-dir` writes `audit-report.json` and `audit-report.md` even when integrity
findings cause exit 1.

| Exit | Meaning |
|---:|---|
| 0 | Audit completed and no finding met the selected threshold |
| 1 | Audit completed and at least one finding met the threshold |
| 2 | CLI usage error |
| 3 | Hard input/config/profile/report-setup failure |
| 4 | Unexpected internal failure |

Content validation confirms parseability and selected structural observations; it is not malware scanning, OCR,
semantic interpretation, legal review, or proof that source content is truthful. Binary fallback explicitly reports
that no structural validator exists.

## Development and release validation

Run the required checks exactly as follows:

```sh
uv run ruff check .
uv run pytest
uv run mypy src
uv build
uv run twine check dist/*
```

CI runs supported Python versions on Windows, Ubuntu, and macOS, then builds distributions and smoke-tests a clean
wheel installation. Release evidence is recorded in [`docs/VALIDATION.md`](docs/VALIDATION.md).
