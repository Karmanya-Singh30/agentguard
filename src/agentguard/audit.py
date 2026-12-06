"""Hash-chained audit log with signed checkpoints (ADR-003/011)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _h(prev: str, seq: int, rec: dict) -> str:
    return hashlib.sha256(prev.encode() + str(seq).encode() + canon(rec)).hexdigest()


class AuditLog:
    """Append-only JSONL. Checkpoint key must be distinct from the token issuer key."""

    def __init__(self, path: str | Path, key: Ed25519PrivateKey, every: int = 10):
        self.path, self.key, self.every = Path(path), key, every
        self.seq, self.head = 0, GENESIS
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                e = json.loads(line)
                self.seq, self.head = e["seq"] + 1, e["hash"]

    def _write(self, rec: dict) -> None:
        h = _h(self.head, self.seq, rec)
        line = canon({"seq": self.seq, "prev": self.head, "rec": rec, "hash": h})
        with self.path.open("ab") as f:
            f.write(line + b"\n")
            f.flush()
        self.seq, self.head = self.seq + 1, h

    def append(self, rec: dict) -> str:
        self._write(rec)
        if self.seq % self.every == 0:
            self.checkpoint()
        return self.head

    def checkpoint(self) -> str:
        self._write({"type": "checkpoint", "head": self.head,
                     "sig": self.key.sign(self.head.encode()).hex()})
        return self.head


def verify(path: str | Path, pub: Ed25519PublicKey, anchored_head: str | None = None) -> tuple[bool, str]:
    """Detects edits, deletions, reordering, bad checkpoint signatures. If `anchored_head` (from an
    external sink) is given, also detects truncation past it. Without an anchor, tail truncation
    after the last checkpoint is NOT detectable."""
    prev, seq, seen_anchor = GENESIS, 0, anchored_head is None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            return False, f"unparseable record at {seq}"
        if e.get("seq") != seq or e.get("prev") != prev:
            return False, f"chain break at {seq}"
        if e.get("hash") != _h(prev, seq, e["rec"]):
            return False, f"hash mismatch at {seq}"
        r = e["rec"]
        if r.get("type") == "checkpoint":
            try:
                pub.verify(bytes.fromhex(r["sig"]), r["head"].encode())
            except (InvalidSignature, ValueError, KeyError):
                return False, f"bad checkpoint signature at {seq}"
            if r["head"] != prev:
                return False, f"checkpoint head mismatch at {seq}"
        prev, seq = e["hash"], seq + 1
        seen_anchor = seen_anchor or prev == anchored_head
    if not seen_anchor:
        return False, "anchored head not found (truncation or rewrite)"
    return True, "ok"
