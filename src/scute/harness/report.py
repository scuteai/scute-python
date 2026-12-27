"""What a content detection looks like on its way to Scute
(POST /v1/auth/:app_id/agent/findings). The API refuses a whole batch over one
name it doesn't accept, so every report is shaped here first."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

#: At most this many kinds in one finding; the rest are counted together as "other".
KINDS_MAX = 20
NAME_MAX = 40
TOOL_MAX = 200

_OUTSIDE = re.compile(r"[^A-Za-z0-9_.-]")


def _name(raw: str) -> str:
    """One half of a kind name: [a-z0-9][a-z0-9_.-]{0,39}. Empty when nothing usable is left."""
    return _OUTSIDE.sub("_", raw).lower().lstrip("_.-")[:NAME_MAX]


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    if isinstance(value, float) and not math.isfinite(value):
        return 0
    return math.floor(value)


def report_kinds(kinds: Mapping[str, Any]) -> dict[str, int]:
    """Kind counts as the API accepts them, whatever a provider called its kinds:
    lowercase names of letters, digits, "_", "." and "-" (anything else becomes
    "_"), starting with a letter or digit, at most 40 characters, with one
    optional ":subkind" of the same form; whole counts above 0; at most 20
    kinds, the first 19 as they are and the rest counted together as "other".
    A name with nothing usable in it is "other" too."""
    out: dict[str, int] = {}
    for raw, n in kinds.items():
        count = _count(n)
        if count <= 0:
            continue
        family, colon, rest = str(raw).partition(":")
        family = _name(family) or "other"
        sub = _name(rest) if colon else ""
        key = f"{family}:{sub}" if sub else family
        out[key] = out.get(key, 0) + count
    if len(out) <= KINDS_MAX:
        return out
    names = list(out)
    kept = {name: out[name] for name in names[:KINDS_MAX - 1]}
    kept["other"] = kept.get("other", 0) + sum(out[name] for name in names[KINDS_MAX - 1:])
    return kept


def report_tool(tool: Any) -> str:
    """A tool name as the API takes it: trimmed, at most 200 characters, never empty."""
    return str("" if tool is None else tool).strip()[:TOOL_MAX] or "unknown"
