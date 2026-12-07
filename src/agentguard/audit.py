"""Hash-chained audit log with mandatory signed checkpoints (ADR-003/011, REVIEW-2 C1).

Honest limit: the hash chain has no secret. Tamper evidence comes from (1) signed checkpoints over
(log_id, seq, head) required every `every` records and (2) an external head anchor. Anyone with file write
access but WITHOUT the checkpoint key cannot produce a log that verifies, but can truncate back to an earlier
checkpoint unless an external anchor is compared. A holder of the checkpoint key can rewrite everything.
Single writer assumed (no file lock); records are fsync'd. A failed write or signature latches the writer.
Reopening verifies the whole file and refuses an unsigned tail unless `recover=True` (ADR-018); recovery signs
up to `every` records that nobody had signed, so only use it after a crash you can account for.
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
    """Append-only JSONL. Checkpoint key must be distinct from the token issuer key.
    `every` is configuration: it must match the value the log was created with."""

    def __init__(self, path: str | Path, key: Ed25519PrivateKey, every: int = 10, recover: bool = False):
        self.path, self.key, self.every = Path(path), key, every
        self.seq, self.head, self.since, self.broken = 0, GENESIS, 0, False
        if self.path.exists() and self.path.stat().st_size > 0:
            # a header with nothing after it is a log that was opened and never used: nothing to adopt
            unused = self.path.read_bytes().count(b"\n") == 1
            ok, why, state = _scan(self.path, key.public_key(), None, recover or unused, every)
            if not ok:
                raise ValueError(f"refusing to append to audit log: {why}")
            self.seq, self.head, self.since, self.log_id = state
            if self.since:  # recovering: sign now, or the next append can exceed `every` for good
                self.checkpoint()
        else:
            self.log_id = uuid.uuid4().hex
            self._write({"type": "header", "log_id": self.log_id, "every": every})

    def _write(self, rec: dict) -> None:
        if self.broken:
            raise RuntimeError("audit log is latched after a failed write; reopen it to continue")
        rec = json.loads(canon(rec))  # hash what a reader will parse (e.g. int keys become strings)
        h = _h(self.head, self.seq, rec)
        line = canon({"seq": self.seq, "prev": self.head, "rec": rec, "hash": h})  # encoding errors: no I/O yet
        try:
            with self.path.open("ab") as f:
                f.write(line + b"\n")
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            self.broken = True  # the file may hold a partial or unsynced record: never append after it
            raise
        self.seq, self.head = self.seq + 1, h

    def append(self, rec: dict) -> str:
        self._write(rec)
        self.since += 1
        if self.since >= self.every:
            try:
                self.checkpoint()
            except Exception:  # noqa: BLE001, S110 - the record stands; checkpoint() has latched the log
                pass
        return self.head

    def checkpoint(self) -> str:
        try:
            sig = self.key.sign(_cp_msg(self.log_id, self.seq, self.head)).hex()
        except BaseException:
            self.broken = True
            raise
        self._write({"type": "checkpoint", "log_id": self.log_id, "head": self.head, "sig": sig})
        self.since = 0
        return self.head


def _scan(path: str | Path, pub: Ed25519PublicKey, anchored_head: str | None, allow_tail: bool,
          pinned_every: int | None) -> tuple[bool, str, tuple | None]:
    """(ok, reason, (next seq, head, records since checkpoint, log id)). Never raises."""
    try:
        prev, seq, since, every, log_id, signed = GENESIS, 0, 0, None, None, False
        seen_anchor = anchored_head is None
        lines = Path(path).read_bytes().split(b"\n")  # not splitlines(): U+2028 etc. are data, not breaks
        if lines.pop() != b"":
            return False, "torn final record", None
        for line in lines:
            e = json.loads(line)
            if set(e) != {"seq", "prev", "rec", "hash"}:
                return False, f"unexpected fields at {seq}", None
            if line.removesuffix(b"\r") != canon(e):  # json.loads keeps the last duplicate key: one spelling only
                return False, f"non-canonical record at {seq}", None
            r = e["rec"]
            if e["seq"] != seq or e["prev"] != prev:
                return False, f"chain break at {seq}", None
            if e["hash"] != _h(prev, seq, r):
                return False, f"hash mismatch at {seq}", None
            t = r.get("type")
            if seq == 0:
                if (set(r) != {"type", "log_id", "every"} or t != "header"
                        or not isinstance(r["every"], int) or r["every"] < 1):
                    return False, "missing header", None
                every, log_id = r["every"], r["log_id"]
                if pinned_every is not None and every != pinned_every:
                    return False, "checkpoint interval does not match configuration", None
            elif t == "checkpoint":
                if set(r) != {"type", "log_id", "head", "sig"} or r["log_id"] != log_id or r["head"] != prev:
                    return False, f"checkpoint mismatch at {seq}", None
                try:
                    pub.verify(bytes.fromhex(r["sig"]), _cp_msg(log_id, seq, prev))
                except (InvalidSignature, ValueError):
                    return False, f"bad checkpoint signature at {seq}", None
                since, signed = 0, True
            elif t == "header":
                return False, f"duplicate header at {seq}", None
            else:
                since += 1
                if since > every:
                    return False, f"missing checkpoint before {seq}", None
            prev, seq = e["hash"], seq + 1
            seen_anchor = seen_anchor or prev == anchored_head
        if seq == 0:
            return False, "empty log", None
        if since > 0 and not allow_tail:
            return False, f"unverified tail of {since} records (call checkpoint())", None
        if not signed and not allow_tail:
            return False, "no signed checkpoint", None
        if not seen_anchor:
            return False, "anchored head not found (truncation or rewrite)", None
        why = "ok" if since == 0 else f"ok (unverified tail {since})"
        return True, why, (seq, prev, since, log_id)
    except Exception as exc:  # noqa: BLE001 - verify must fail closed, never crash
        return False, f"malformed log: {type(exc).__name__}", None


def verify(path: str | Path, pub: Ed25519PublicKey, anchored_head: str | None = None,
           allow_unverified_tail: bool = False, every: int | None = None) -> tuple[bool, str]:
    """Never raises. Requires a header, valid chain, a valid signed checkpoint at least every `every`
    records, and (unless allowed) no unverified tail. Pass `every` to pin the interval you configured.
    With `anchored_head` from an external sink, also detects rollback/truncation past it."""
    return _scan(path, pub, anchored_head, allow_unverified_tail, every)[:2]
