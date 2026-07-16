"""Strict TOML policy loading and CLI override handling."""

from __future__ import annotations

import tomllib
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Literal

FailOn = Literal["error", "warning"]
ContentMode = Literal["off", "safe", "full"]
OrphanPolicy = Literal["error", "warning", "ignore"]
SymlinkPolicy = Literal["reject", "internal-only"]


@dataclass(frozen=True)
class Policy:
    content_roots: tuple[str, ...] = ("documents",)
    source_extensions: tuple[str, ...] = (".pdf", ".xhtml", ".html", ".xml", ".bin")
    permitted_metadata_names: tuple[str, ...] = (
        "archive.json",
        "manifest.jsonl",
        "audit-report.json",
        "audit-report.md",
        ".archive.lock",
    )
    permitted_temp_suffixes: tuple[str, ...] = (".part", ".tmp", ".lock")
    orphan_policy: OrphanPolicy = "error"
    symlink_policy: SymlinkPolicy = "reject"
    content_validation: ContentMode = "safe"
    max_content_bytes: int = 100_000_000
    max_pdf_pages: int = 10_000
    content_timeout_seconds: float = 10.0
    fail_on: FailOn = "error"
    jobs: int = 1
    ignored_url_query_parameters: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        for key, item in value.items():
            if isinstance(item, tuple):
                value[key] = list(item)
        return value


class ConfigurationError(ValueError):
    """A configuration file is invalid or contains unknown keys."""


def load_policy(path: Path | None, **overrides: Any) -> Policy:
    policy = Policy()
    if path is not None:
        try:
            document = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigurationError(f"Cannot read configuration: {exc}") from exc
        if set(document) != {"policy"}:
            unknown = sorted(set(document) - {"policy"})
            detail = f"unknown top-level keys: {', '.join(unknown)}" if unknown else "missing [policy] table"
            raise ConfigurationError(detail)
        table = document["policy"]
        if not isinstance(table, dict):
            raise ConfigurationError("[policy] must be a TOML table")
        allowed = {item.name for item in fields(Policy)}
        unknown = sorted(set(table) - allowed)
        if unknown:
            raise ConfigurationError(f"unknown policy keys: {', '.join(unknown)}")
        converted = {key: _coerce(key, value) for key, value in table.items()}
        try:
            policy = replace(policy, **converted)
        except TypeError as exc:
            raise ConfigurationError(str(exc)) from exc
    clean_overrides = {key: value for key, value in overrides.items() if value is not None}
    try:
        policy = replace(policy, **clean_overrides)
    except TypeError as exc:
        raise ConfigurationError(str(exc)) from exc
    _validate(policy)
    return policy


def _coerce(key: str, value: Any) -> Any:
    if key in {
        "content_roots",
        "source_extensions",
        "permitted_metadata_names",
        "permitted_temp_suffixes",
        "ignored_url_query_parameters",
    }:
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ConfigurationError(f"policy.{key} must be an array of strings")
        return tuple(value)
    return value


def _validate(policy: Policy) -> None:
    if policy.fail_on not in {"error", "warning"}:
        raise ConfigurationError("policy.fail_on must be error or warning")
    if policy.orphan_policy not in {"error", "warning", "ignore"}:
        raise ConfigurationError("policy.orphan_policy must be error, warning, or ignore")
    if policy.symlink_policy not in {"reject", "internal-only"}:
        raise ConfigurationError("policy.symlink_policy must be reject or internal-only")
    if policy.content_validation not in {"off", "safe", "full"}:
        raise ConfigurationError("policy.content_validation must be off, safe, or full")
    if policy.jobs < 1:
        raise ConfigurationError("policy.jobs must be at least 1")
    if (
        isinstance(policy.content_timeout_seconds, bool)
        or not isinstance(policy.content_timeout_seconds, (int, float))
        or policy.content_timeout_seconds <= 0
    ):
        raise ConfigurationError("policy.content_timeout_seconds must be a positive number")
    if policy.max_content_bytes < 1 or policy.max_pdf_pages < 1:
        raise ConfigurationError("content safeguards must be positive")
    if not policy.content_roots or not all(is_safe_content_root(root) for root in policy.content_roots):
        raise ConfigurationError("policy.content_roots must contain portable top-level directory names")


def is_safe_content_root(value: str) -> bool:
    """Return whether an inventory root is one portable path component."""

    if not value or value in {".", ".."} or any(ord(character) < 32 for character in value):
        return False
    if "/" in value or "\\" in value or value.endswith((".", " ")):
        return False
    windows = PureWindowsPath(value)
    posix = PurePosixPath(value)
    return not windows.drive and not windows.is_absolute() and not posix.is_absolute()
