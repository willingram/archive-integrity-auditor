"""Packaged schema loading and line-preserving JSON/JSONL parsing."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, cast

from jsonschema import Draft202012Validator, FormatChecker

SCHEMA_FILES = {
    "archive-v2": "archive-v2.schema.json",
    "archive-companies-house-v2": "archive-companies-house-v2.schema.json",
    "manifest-v2": "manifest-v2.schema.json",
    "manifest-companies-house-v2": "manifest-companies-house-v2.schema.json",
    "index-companies-house-v2": "index-companies-house-v2.schema.json",
    "run-v2": "run-v2.schema.json",
    "report": "audit-report.schema.json",
    "config": "config.schema.json",
}


class SchemaResourceError(RuntimeError):
    """A packaged schema is missing or invalid."""


@dataclass(frozen=True)
class JsonlEvent:
    line: int
    value: dict[str, Any] | None = None
    kind: str = "record"
    message: str | None = None


def schema_directory() -> Path:
    candidates = (
        Path(__file__).resolve().parents[2] / "schemas",
        Path(__file__).resolve().parent / "data" / "schemas",
        Path(__file__).resolve().parents[1] / "schemas",
    )
    for candidate in candidates:
        if (candidate / SCHEMA_FILES["report"]).is_file():
            return candidate
    raise SchemaResourceError("Installed schema files are missing")


@cache
def load_schema(kind: str) -> dict[str, Any]:
    try:
        filename = SCHEMA_FILES[kind]
    except KeyError as exc:
        raise SchemaResourceError(f"Unknown schema kind: {kind}") from exc
    try:
        value = json.loads((schema_directory() / filename).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SchemaResourceError(f"Cannot load {kind} schema: {exc}") from exc
    if not isinstance(value, dict):
        raise SchemaResourceError(f"Published {kind} schema is not an object")
    Draft202012Validator.check_schema(value)
    return cast(dict[str, Any], value)


def validation_errors(kind: str, value: dict[str, Any]) -> list[tuple[str, str]]:
    validator = Draft202012Validator(load_schema(kind), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(value), key=lambda item: (list(item.absolute_path), item.message))
    result: list[tuple[str, str]] = []
    for error in errors:
        field = ".".join(str(part) for part in error.absolute_path) or "<root>"
        result.append((field, error.message))
    return result


def parse_json_file(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        raise
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    if not isinstance(value, dict):
        raise ValueError("top-level JSON value must be an object")
    return cast(dict[str, Any], value)


def iter_jsonl(path: Path) -> Iterator[JsonlEvent]:
    with path.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            if not raw_line.strip():
                yield JsonlEvent(line_number, kind="blank", message="Blank JSONL line is not permitted.")
                continue
            try:
                value = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                yield JsonlEvent(
                    line_number,
                    kind="malformed",
                    message=f"Malformed JSON at column {exc.colno}: {exc.msg}",
                )
                continue
            if not isinstance(value, dict):
                yield JsonlEvent(line_number, kind="non-object", message="JSONL record must be an object.")
                continue
            yield JsonlEvent(line_number, cast(dict[str, Any], value))


def write_schema(kind: str, output: Path | None) -> str:
    rendered = json.dumps(load_schema(kind), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    return rendered
