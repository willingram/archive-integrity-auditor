"""Source-neutral canonical stable-identifier helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(value: Any) -> str:
    """Render the producer contract's canonical JSON representation."""

    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def stable_digest(*parts: str) -> str:
    """Hash a canonical JSON array of stable source-identity components."""

    return hashlib.sha256(canonical_json(list(parts)).encode("utf-8")).hexdigest()

