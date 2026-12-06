"""Argument canonicalization (ADR-008/010). Anything unrepresentable raises Unrepresentable."""
from __future__ import annotations

import posixpath
import unicodedata

MAX_ARGS = 64
MAX_STR = 4096
MAX_DEPTH = 3


class Unrepresentable(ValueError):
    """Arguments cannot be flattened to safe scalar facts; caller must deny."""


def _clean_str(s: str) -> str:
    s = unicodedata.normalize("NFC", s)
    if len(s) > MAX_STR:
        raise Unrepresentable("string too long")
    if any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise Unrepresentable("control character")
    return s


def _clean_path(s: str) -> str:
    s = _clean_str(s).replace("\\", "/")
    n = posixpath.normpath(s)
    if n == ".." or n.startswith("../") or "/../" in n:
        raise Unrepresentable("path traversal")
    return n


def flatten(args: dict, _prefix: str = "", _depth: int = 0) -> dict[str, str | int | bool]:
    """Flatten nested dicts to dotted keys; scalars only. Keys ending in 'path' are normalized."""
    if _depth > MAX_DEPTH:
        raise Unrepresentable("too deep")
    out: dict[str, str | int | bool] = {}
    for k, v in args.items():
        if not isinstance(k, str):
            raise Unrepresentable("non-string key")
        key = _prefix + _clean_str(k)
        if isinstance(v, dict):
            out.update(flatten(v, key + ".", _depth + 1))
        elif isinstance(v, bool | int):
            out[key] = v
        elif isinstance(v, str):
            out[key] = _clean_path(v) if key.lower().endswith("path") else _clean_str(v)
        else:
            raise Unrepresentable(f"unsupported type for {key}")
        if len(out) > MAX_ARGS:
            raise Unrepresentable("too many args")
    return out
