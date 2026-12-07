"""The single decision function (ADR-008). Most restrictive layer wins: DENY > APPROVE > ALLOW.

`evaluate` is total: any internal error is a DENY. Executors must run `Verdict.args` (canonical), not raw args.
`now` is host-supplied (tests/replay); never take it from the agent.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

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
    allowed_args: dict[str, frozenset[str]] | None = None  # tool -> permitted arg keys (undeclared => DENY)
    resolve_paths: bool = False  # opt-in realpath() on path-like args (follows symlinks)


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    reason: str
    args: dict  # canonical args to execute; empty when denied before canonicalization


RiskFn = Callable[[ToolCall, str], Decision]  # a *requested* decision; combined, never trusted to loosen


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


def _core(call: ToolCall, token: str, pub: PublicKey, state: State, rules: Rules,
          now: dt.datetime | None, risk: RiskFn | None, registry: Any, identity: Any) -> Verdict:
    try:
        flat = flatten(call.args, rules.resolve_paths)
    except Unrepresentable as e:
        return Verdict(Decision.DENY, f"unrepresentable args: {e}", {})
    if registry is not None:  # tool-identity pinning (ADR-010); duck-typed: check(identity)->(Decision, str)
        d, why = registry.check(identity)
        if d != Decision.ALLOW:
            return Verdict(Decision.DENY, f"tool identity: {why}", flat)
    try:
        rids = tokens.revocation_ids(token, pub)
    except Exception:  # noqa: BLE001 - fail closed on any token error
        return Verdict(Decision.DENY, "invalid token", flat)
    if state.is_revoked(rids):
        return Verdict(Decision.DENY, "revoked", flat)
    if rules.allowed_args is not None and call.tool in rules.allowed_args \
            and not set(flat) <= rules.allowed_args[call.tool]:
        return Verdict(Decision.DENY, "undeclared argument", flat)
    if not tokens.verify(token, pub, call.tool, flat, now):
        return Verdict(Decision.DENY, "token does not authorize call", flat)
    layers = [Decision.ALLOW]
    if call.tool in rules.approve_tools:
        layers.append(Decision.APPROVE)
    if risk is not None:
        r = risk(ToolCall(call.tool, flat), rids[0])
        layers.append(r if isinstance(r, Decision) else Decision.DENY)
    final = combine(*layers)
    if final != Decision.DENY and rules.max_calls is not None and not state.consume(rids[0], rules.max_calls):
        return Verdict(Decision.DENY, "call budget exhausted", flat)  # APPROVE spends budget too (REVIEW-2 M2)
    return Verdict(final, "ok" if final == Decision.ALLOW else "restricted by rule/risk", flat)


def evaluate(call: ToolCall, token: str, pub: PublicKey, state: State, rules: Rules = Rules(),
             now: dt.datetime | None = None, risk: RiskFn | None = None, audit: Any = None,
             registry: Any = None, identity: Any = None) -> Verdict:
    """Total decision function. With `audit`, the decision is recorded BEFORE it is returned (write-ahead,
    ADR-011); an audit failure turns the verdict into DENY."""
    try:
        v = _core(call, token, pub, state, rules, now, risk, registry, identity)
    except Exception:  # noqa: BLE001 - fail closed (REVIEW-2 M1)
        v = Verdict(Decision.DENY, "internal error", {})
    if audit is not None:
        try:
            ah = hashlib.sha256(repr(sorted(v.args.items())).encode()).hexdigest()
            audit.append({"type": "decision", "tool": call.tool, "decision": v.decision.name,
                          "reason": v.reason, "args_sha256": ah})
        except Exception:  # noqa: BLE001
            return Verdict(Decision.DENY, "audit failure", v.args)
    return v


def decide(call: ToolCall, token: str, pub: PublicKey, state: State, rules: Rules = Rules(),
           now: dt.datetime | None = None, risk: RiskFn | None = None, **kw: Any) -> tuple[Decision, str]:
    v = evaluate(call, token, pub, state, rules, now, risk, **kw)
    return v.decision, v.reason
