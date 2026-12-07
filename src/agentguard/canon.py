"""Argument canonicalization (ADR-008/010). Anything unrepresentable raises Unrepresentable.

Callers MUST execute the canonical args (policy.Verdict.args), never the raw ones (REVIEW-2 H1).
"""
from __future__ import annotations

import math
import os
import posixpath
import unicodedata

MAX_ARGS = 64
MAX_STR = 4096
MAX_DEPTH = 3
PATH_SUFFIXES = ("path", "dir", "directory", "file", "filename", "folder", "root")


class Unrepresentable(ValueError):
    """Arguments cannot be flattened to safe scalar facts; caller must deny."""


def _clean_str(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)  # folds fullwidth/compat forms (e.g. U+FF0F -> '/')
    if len(s) > MAX_STR:
        raise Unrepresentable("string too long")
    if any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in s):
        raise Unrepresentable("control or surrogate character")
    return s


def _is_path_key(key: str) -> bool:
    return key.lower().rsplit(".", 1)[-1].endswith(PATH_SUFFIXES)


def _clean_path(s: str, resolve: bool) -> str:
    s = _clean_str(s).replace("\\", "/")
    if any(seg == ".." for seg in s.split("/")):  # never collapse '..': reject (symlink-safe, REVIEW-2 H1c)
        raise Unrepresentable("path traversal")
    n = posixpath.normpath(s)
    if resolve:  # opt-in physical resolution against the real filesystem (follows symlinks)
        n = os.path.realpath(n).replace("\\", "/")
    return n


def flatten(args: dict, resolve: bool = False, _prefix: str = "", _depth: int = 0) -> dict[str, str | int | bool]:
    """Flatten nested dicts to dotted keys; scalars only. User keys may not contain '.' (collision)."""
    if _depth > MAX_DEPTH:
        raise Unrepresentable("too deep")
    out: dict[str, str | int | bool] = {}
    seen: set[str] = set()
    for k, v in args.items():
        if not isinstance(k, str):
            raise Unrepresentable("non-string key")
        k = _clean_str(k)
        if "." in k:
            raise Unrepresentable("'.' in key")
        if k in seen:  # distinct raw keys that normalise to one would silently overwrite
            raise Unrepresentable("key collision")
        seen.add(k)
        key = _prefix + k
        if isinstance(v, dict):
            sub = flatten(v, resolve, key + ".", _depth + 1)
            if sub.keys() & out.keys():
                raise Unrepresentable("key collision")
            out.update(sub)
        elif isinstance(v, bool | int):
            if not -(2**63) <= v < 2**63:  # Biscuit integers are 64-bit; huge ints also break repr()
                raise Unrepresentable(f"integer out of range for {key}")
            out[key] = v
        elif isinstance(v, float):
            if not math.isfinite(v):
                raise Unrepresentable(f"non-finite number for {key}")
            out[key] = repr(v)  # Biscuit has no floats; canonical string form
        elif isinstance(v, str):
            out[key] = _clean_path(v, resolve) if _is_path_key(key) else _clean_str(v)
        else:
            raise Unrepresentable(f"unsupported type for {key}")
        if len(out) > MAX_ARGS:
            raise Unrepresentable("too many args")
    return out
