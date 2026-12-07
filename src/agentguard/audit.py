"""Hash-chained audit log with mandatory signed checkpoints (ADR-003/011, REVIEW-2 C1).

Honest limit: the hash chain has no secret. Tamper evidence comes from (1) signed checkpoints over
(log_id, seq, head) required every `every` records and (2) an external head anchor. Anyone with file write
access but WITHOUT the checkpoint key cannot produce a log that verifies, but can truncate back to an earlier
checkpoint unless an external anchor is compared. A holder of the checkpoint key can rewrite everything.
Single writer assumed (no file lock); records are fsync'd.
"""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()


def _h(prev: str, seq: int, rec: dict) -> str:
    return hashlib.sha256(prev.encode() + b"|" + str(seq).encode() + b"|" + canon(rec)).hexdigest()


def _cp_msg(log_id: str, seq: int, head: str) -> bytes:
    return canon({"log_id": log_id, "seq": seq, "head": head})


class AuditLog:
    """Append-only JSONL. Checkpoint key must be distinct from the token issuer key."""

    def __init__(self, path: str | Path, key: Ed25519PrivateKey, every: int = 10):
        self.path, self.key = Path(path), key
        self.seq, self.head, self.since = 0, GENESIS, 0
        if self.path.exists() and self.path.stat().st_size > 0:
            for line in self.path.read_text(encoding="utf-8").splitlines():
                try:
                    e = json.loads(line)
                except json.JSONDecodeError as exc:  # torn tail: refuse explicitly, never silently fork
                    raise ValueError("audit log has a torn/corrupt record; refusing to append") from exc
                r = e["rec"]
                if r.get("type") == "header":
                    self.log_id, self.every = r["log_id"], r["every"]
                self.since = 0 if r.get("type") in ("header", "checkpoint") else self.since + 1
                self.seq, self.head = e["seq"] + 1, e["hash"]
        else:
            self.log_id, self.every = uuid.uuid4().hex, every
            self._write({"type": "header", "log_id": self.log_id, "every": every})

    def _write(self, rec: dict) -> None:
        h = _h(self.head, self.seq, rec)
        line = canon({"seq": self.seq, "prev": self.head, "rec": rec, "hash": h})
        with self.path.open("ab") as f:
            f.write(line + b"\n")
            f.flush()
            os.fsync(f.fileno())
        self.seq, self.head = self.seq + 1, h

    def append(self, rec: dict) -> str:
        self._write(rec)
        self.since += 1
        if self.since >= self.every:
            self.checkpoint()
        return self.head

    def checkpoint(self) -> str:
        sig = self.key.sign(_cp_msg(self.log_id, self.seq, self.head)).hex()
        self._write({"type": "checkpoint", "log_id": self.log_id, "head": self.head, "sig": sig})
        self.since = 0
        return self.head


def verify(path: str | Path, pub: Ed25519PublicKey, anchored_head: str | None = None,
           allow_unverified_tail: bool = False) -> tuple[bool, str]:
    """Never raises. Requires a header, valid chain, a valid signed checkpoint at least every `every`
    records, and (unless allowed) no unverified tail. With `anchored_head` from an external sink, also detects
    rollback/truncation past it."""
    try:
        prev, seq, since, every, log_id = GENESIS, 0, 0, None, None
        seen_anchor = anchored_head is None
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            e = json.loads(line)
            r = e["rec"]
            if e["seq"] != seq or e["prev"] != prev:
                return False, f"chain break at {seq}"
            if e["hash"] != _h(prev, seq, r):
                return False, f"hash mismatch at {seq}"
            t = r.get("type")
            if seq == 0:
                if t != "header" or not isinstance(r.get("every"), int) or r["every"] < 1:
                    return False, "missing header"
                every, log_id = r["every"], r["log_id"]
                since = 0
            elif t == "checkpoint":
                if r.get("log_id") != log_id or r["head"] != prev:
                    return False, f"checkpoint mismatch at {seq}"
                try:
                    pub.verify(bytes.fromhex(r["sig"]), _cp_msg(log_id, seq, prev))
                except (InvalidSignature, ValueError):
                    return False, f"bad checkpoint signature at {seq}"
                since = 0
            elif t == "header":
                return False, f"duplicate header at {seq}"
            else:
                since += 1
                if since > every:
                    return False, f"missing checkpoint before {seq}"
            prev, seq = e["hash"], seq + 1
            seen_anchor = seen_anchor or prev == anchored_head
        if seq == 0:
            return False, "empty log"
        if since > 0 and not allow_unverified_tail:
            return False, f"unverified tail of {since} records (call checkpoint())"
        if not seen_anchor:
            return False, "anchored head not found (truncation or rewrite)"
        return True, "ok" if since == 0 else f"ok (unverified tail {since})"
    except Exception as exc:  # noqa: BLE001 - verify must fail closed, never crash
        return False, f"malformed log: {type(exc).__name__}"
