"""Human approval queue (ADR-009). Approvals are bound to (identity, args, revocation ids),
single-use, short-lived, default deny. Revocation/expiry are re-checked at consume time."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import os
import sqlite3
import uuid

from biscuit_auth import PublicKey

from . import tokens
from .audit import canon
from .canon import flatten
from .identity import ToolIdentity
from .policy import State, ToolCall

UTC = dt.UTC


def bound_hash(call: ToolCall, token: str, pub: PublicKey,
               identity: ToolIdentity | None = None) -> str:
    """sha256 over canonical JSON of (tool identity, flattened args, revocation ids). May raise."""
    ident = [identity.server_id, identity.tool_name, identity.description_hash] if identity else None
    obj = {"tool": call.tool, "ident": ident, "args": flatten(call.args),
           "rids": tokens.revocation_ids(token, pub)}
    return hashlib.sha256(canon(obj)).hexdigest()


def _ts(now: dt.datetime | None) -> float:
    return (now or dt.datetime.now(UTC)).timestamp()


class Approvals:
    """SQLite queue. `key` MACs each row so out-of-band DB edits are detected; pass a stable
    secret to survive restarts (default: random per instance, so old rows become unusable)."""

    def __init__(self, path: str = ":memory:", ttl: float = 300.0, key: bytes | None = None):
        self.ttl = ttl
        self._key = key or os.urandom(32)
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute(
            "create table if not exists approvals(id text primary key, bound text not null,"
            " expires real not null, status text not null, approver text, consumed integer not null,"
            " tag text not null)")

    def close(self) -> None:
        self.db.close()

    def _tag(self, id_: str, bound: str, expires: float, status: str, approver: str | None,
             consumed: int) -> str:
        msg = canon([id_, bound, expires, status, approver, consumed])
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def request(self, call: ToolCall, token: str, pub: PublicKey, now: dt.datetime | None = None,
                identity: ToolIdentity | None = None) -> str:
        bound = bound_hash(call, token, pub, identity)
        id_, exp = uuid.uuid4().hex, _ts(now) + self.ttl
        self.db.execute("insert into approvals values(?,?,?,?,?,?,?)",
                        (id_, bound, exp, "pending", None, 0, self._tag(id_, bound, exp, "pending", None, 0)))
        return id_

    def resolve(self, request_id: str, approver: str, approve: bool,
                now: dt.datetime | None = None) -> bool:
        """True iff a pending, unexpired, untampered request was moved to approved/denied."""
        try:
            if not approver:
                return False
            self.db.execute("begin immediate")
            try:
                row = self.db.execute("select bound,expires,status,approver,consumed,tag from approvals"
                                      " where id=?", (request_id,)).fetchone()
                ok = (row is not None and row[2] == "pending" and _ts(now) < row[1]
                      and hmac.compare_digest(row[5], self._tag(request_id, *row[:5])))
                if ok:
                    st = "approved" if approve else "denied"
                    self.db.execute("update approvals set status=?, approver=?, tag=? where id=?",
                                    (st, approver, self._tag(request_id, row[0], row[1], st, approver, 0),
                                     request_id))
                self.db.execute("commit")
                return ok
            except BaseException:
                self.db.execute("rollback")
                raise
        except Exception:  # noqa: BLE001 - fail closed
            return False

    def consume(self, call: ToolCall, token: str, pub: PublicKey, state: State,
                now: dt.datetime | None = None, identity: ToolIdentity | None = None,
                audience: str | None = None, max_lifetime: dt.timedelta | None = None) -> bool:
        """True only once per approval, and only if everything still holds at execution time."""
        try:
            bound = bound_hash(call, token, pub, identity)
            rids = tokens.revocation_ids(token, pub)
            if state.is_revoked(rids):
                return False
            if not tokens.verify(token, pub, call.tool, flatten(call.args),
                                 now or dt.datetime.now(UTC), audience, max_lifetime):
                return False
            t = _ts(now)
            self.db.execute("begin immediate")
            try:
                hit = False
                for id_, exp, appr, tag in self.db.execute(
                        "select id,expires,approver,tag from approvals where bound=? and"
                        " status='approved' and consumed=0 and expires>?", (bound, t)).fetchall():
                    if not hmac.compare_digest(tag, self._tag(id_, bound, exp, "approved", appr, 0)):
                        continue
                    new = self._tag(id_, bound, exp, "approved", appr, 1)
                    cur = self.db.execute("update approvals set consumed=1, tag=? where id=? and"
                                          " consumed=0", (new, id_))
                    hit = cur.rowcount == 1
                    break
                self.db.execute("commit")
                return hit
            except BaseException:
                self.db.execute("rollback")
                raise
        except Exception:  # noqa: BLE001 - fail closed
            return False
