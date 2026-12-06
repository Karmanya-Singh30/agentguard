"""The single decision function (ADR-008). Most restrictive layer wins: DENY > APPROVE > ALLOW."""
from __future__ import annotations

import datetime as dt
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum

from biscuit_auth import PublicKey

from . import tokens
from .canon import Unrepresentable, flatten


class Decision(IntEnum):
    ALLOW = 0
    APPROVE = 1
    DENY = 2


def combine(*ds: Decision) -> Decision:
    """The only place decisions are merged: the most restrictive wins."""
    return max(ds, default=Decision.ALLOW)


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Rules:
    approve_tools: frozenset[str] = frozenset()
    max_calls: int | None = None


RiskFn = Callable[[ToolCall, str], Decision]  # returns a *requested* decision; combined, never trusted to loosen


class State:
    """Revocation set and call counters (SQLite; ':memory:' for tests)."""

    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute("create table if not exists revoked(rid text primary key)")
        self.db.execute("create table if not exists counters(rid text primary key, n integer not null)")

    def close(self) -> None:
        self.db.close()

    def revoke(self, rid: str) -> None:
        self.db.execute("insert or ignore into revoked values(?)", (rid,))

    def is_revoked(self, rids: list[str]) -> bool:
        q = ",".join("?" * len(rids))
        return self.db.execute(f"select 1 from revoked where rid in ({q}) limit 1", rids).fetchone() is not None

    def consume(self, rid: str, limit: int) -> bool:
        self.db.execute("insert or ignore into counters values(?, 0)", (rid,))
        cur = self.db.execute("update counters set n = n + 1 where rid = ? and n < ?", (rid, limit))
        return cur.rowcount == 1


def decide(call: ToolCall, token: str, pub: PublicKey, state: State, rules: Rules = Rules(),
           now: dt.datetime | None = None, risk: RiskFn | None = None) -> tuple[Decision, str]:
    try:
        flat = flatten(call.args)
    except Unrepresentable as e:
        return Decision.DENY, f"unrepresentable args: {e}"
    try:
        rids = tokens.revocation_ids(token, pub)
    except Exception:  # noqa: BLE001 - fail closed on any token error
        return Decision.DENY, "invalid token"
    if state.is_revoked(rids):
        return Decision.DENY, "revoked"
    if not tokens.verify(token, pub, call.tool, flat, now):
        return Decision.DENY, "token does not authorize call"
    layers = [Decision.ALLOW]
    if call.tool in rules.approve_tools:
        layers.append(Decision.APPROVE)
    if risk is not None:
        layers.append(risk(ToolCall(call.tool, flat), rids[0]))
    final = combine(*layers)
    if final == Decision.ALLOW and rules.max_calls is not None \
            and not state.consume(rids[0], rules.max_calls):
        return Decision.DENY, "call budget exhausted"
    return final, "ok" if final == Decision.ALLOW else "restricted by rule/risk"
