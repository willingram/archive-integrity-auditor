"""Fail closed when built distributions omit public data or contain local residue."""

from __future__ import annotations

import sys
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path

REQUIRED_SUFFIXES = {
    "README.md",
    "LICENSE",
    "schemas/archive-v2.schema.json",
    "schemas/archive-companies-house-v2.schema.json",
    "schemas/manifest-v2.schema.json",
    "schemas/manifest-companies-house-v2.schema.json",
    "schemas/index-companies-house-v2.schema.json",
    "examples/companies-house-v2/archive.json",
    "examples/companies-house-v2/manifest.jsonl",
}
FORBIDDEN_CONTENT = (
    b"C:" + b"\\Users\\",
    b"C:" + b"\\Code\\",
    b"experiment" + b"-001",
    b"Obsidian" + b" Vault",
    b"Pecan" + b" Macaroon",
)
FORBIDDEN_NAMES = (b"__py" + b"cache__", b".pytest" + b"_cache")
EXPECTED_PROJECT_URLS = {
    "Homepage": "https://github.com/willingram/archive-integrity-auditor",
    "Repository": "https://github.com/willingram/archive-integrity-auditor",
    "Issues": "https://github.com/willingram/archive-integrity-auditor/issues",
    "Changelog": "https://github.com/willingram/archive-integrity-auditor/blob/master/CHANGELOG.md",
}


def members(path: Path) -> dict[str, bytes]:
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            return {name.replace("\\", "/"): archive.read(name) for name in archive.namelist()}
    if path.name.endswith(".tar.gz"):
        result: dict[str, bytes] = {}
        with tarfile.open(path, "r:gz") as archive:
            for item in archive.getmembers():
                if item.isfile():
                    handle = archive.extractfile(item)
                    if handle is not None:
                        result[item.name.replace("\\", "/")] = handle.read()
        return result
    raise ValueError(f"Unsupported distribution: {path}")


def project_url_errors(payload: bytes, metadata_name: str) -> list[str]:
    metadata = BytesParser().parsebytes(payload)
    actual: dict[str, str] = {}
    errors: list[str] = []
    for raw_value in metadata.get_all("Project-URL", []):
        label, separator, url = str(raw_value).partition(",")
        label = label.strip()
        url = url.strip()
        if not separator or not label or not url:
            errors.append(f"{metadata_name} contains malformed Project-URL: {raw_value!r}")
            continue
        if label in actual:
            errors.append(f"{metadata_name} contains duplicate Project-URL label: {label!r}")
            continue
        actual[label] = url
    if actual != EXPECTED_PROJECT_URLS:
        errors.append(f"{metadata_name} Project-URLs are {actual!r}, expected {EXPECTED_PROJECT_URLS!r}")
    return errors


def distribution_metadata(content: dict[str, bytes], path: Path) -> tuple[bytes, str]:
    if path.suffix == ".whl":
        candidates = [payload for name, payload in content.items() if name.endswith(".dist-info/METADATA")]
        metadata_name = "wheel METADATA"
    else:
        candidates = [payload for name, payload in content.items() if name.count("/") == 1 and name.endswith("/PKG-INFO")]
        metadata_name = "sdist PKG-INFO"
    if len(candidates) != 1:
        raise SystemExit(f"{path.name} must contain exactly one {metadata_name}, found {len(candidates)}")
    return candidates[0], metadata_name


def main(directory: str) -> int:
    paths = sorted(path for path in Path(directory).glob("*") if path.suffix == ".whl" or path.name.endswith(".tar.gz"))
    if not paths:
        raise SystemExit("No distributions found")
    for path in paths:
        content = members(path)
        names = set(content)
        for required in REQUIRED_SUFFIXES:
            if not any(name.endswith(required) for name in names):
                raise SystemExit(f"{path.name} is missing {required}")
        for name, payload in content.items():
            for marker in FORBIDDEN_CONTENT:
                if marker in payload:
                    raise SystemExit(f"{path.name} contains forbidden marker {marker!r} in {name}")
            for marker in FORBIDDEN_NAMES:
                if marker in name.encode():
                    raise SystemExit(f"{path.name} contains forbidden path {name}")
        payload, metadata_name = distribution_metadata(content, path)
        errors = project_url_errors(payload, metadata_name)
        if errors:
            raise SystemExit("; ".join(errors))
    print(f"Inspected {len(paths)} clean distributions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
