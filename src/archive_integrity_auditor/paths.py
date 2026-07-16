"""Cross-platform lexical and resolved path containment checks."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{number}" for number in range(1, 10)),
    *(f"LPT{number}" for number in range(1, 10)),
}


@dataclass(frozen=True)
class PathDecision:
    safe: bool
    absolute_path: Path | None = None
    code: str | None = None
    message: str | None = None
    portability_codes: tuple[str, ...] = ()


def validate_manifest_path(root: Path, raw: object, symlink_policy: str) -> PathDecision:
    if not isinstance(raw, str):
        return _reject("path.invalid-type", "Manifest path must be a string.")
    if not raw:
        return _reject("path.empty", "Manifest path is empty.")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        return _reject("path.control-character", "Manifest path contains a control character.")
    if "\\" in raw:
        return _reject("path.not-normalized", "Manifest paths must use forward slashes.")
    windows = PureWindowsPath(raw)
    if raw.startswith("//") or windows.is_absolute():
        return _reject("path.absolute", "Absolute and UNC paths are forbidden.")
    if windows.drive:
        return _reject("path.drive-relative", "Drive-qualified paths are forbidden.")
    posix = PurePosixPath(raw)
    if posix.is_absolute():
        return _reject("path.absolute", "Absolute paths are forbidden.")
    parts = posix.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        code = "path.parent-traversal" if ".." in parts else "path.not-normalized"
        return _reject(code, "Path must be normalized and must not traverse parents.")
    if str(posix) != raw:
        return _reject("path.not-normalized", "Path is not in normalized archive-relative form.")

    portability: list[str] = []
    for part in parts:
        stem = part.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED:
            portability.append("path.windows-reserved-name")
        if part.endswith((".", " ")):
            portability.append("path.trailing-dot-space")
        if re.search(r'[<>:"|?*]', part):
            portability.append("path.windows-invalid-character")

    root_resolved = root.resolve(strict=True)
    candidate = root.joinpath(*parts)
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        return _reject("path.resolve-failed", f"Path could not be resolved safely: {exc}")
    if not _is_within(resolved, root_resolved):
        return _reject("path.escape", "Resolved path escapes the archive root.")

    cursor = root
    for part in parts:
        cursor = cursor / part
        try:
            is_link = cursor.is_symlink()
        except OSError as exc:
            return _reject("path.resolve-failed", f"Path component could not be inspected: {exc}")
        if not is_link:
            continue
        if symlink_policy == "reject":
            return _reject("path.symlink-rejected", "Manifest path traverses a symlink.")
        try:
            target = cursor.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            return _reject("path.resolve-failed", f"Symlink could not be resolved safely: {exc}")
        if not _is_within(target, root_resolved):
            return _reject("path.symlink-escape", "Symlink target escapes the archive root.")
    return PathDecision(True, resolved, portability_codes=tuple(sorted(set(portability))))


def collision_keys(path: str) -> tuple[str, str, str]:
    normalized = os.path.normpath(path.replace("/", os.sep)).replace(os.sep, "/")
    return path, normalized, normalized.casefold()


def _is_within(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _reject(code: str, message: str) -> PathDecision:
    return PathDecision(False, code=code, message=message)
