"""Biscuit capability tokens: mint, attenuate, verify (ADR-001, ADR-008)."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from biscuit_auth import (
    AuthorizerBuilder,
    Biscuit,
    BiscuitBuilder,
    BlockBuilder,
    Fact,
    KeyPair,
    PublicKey,
)

UTC = dt.UTC
MAX_AUTH_TIME = dt.timedelta(milliseconds=100)  # Biscuit default is 1 ms (spurious DENY under load)


def _iso(t: dt.datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Issuer:
    keypair: KeyPair

    @classmethod
    def new(cls) -> Issuer:
        return cls(KeyPair())

    @property
    def public_key(self) -> PublicKey:
        return self.keypair.public_key

    def mint(self, tools: list[str], expires: dt.datetime, agent: str = "agent") -> str:
        b = BiscuitBuilder(
            "agent({a}); check if time($t), $t < {exp};",
            {"a": agent, "exp": expires.astimezone(UTC)},
        )
        for t in tools:
            b.add_fact(Fact("right({t})", {"t": t}))
        return b.build(self.keypair.private_key).to_base64()


def attenuate(token: str, public_key: PublicKey, *, tools: list[str] | None = None,
              expires: dt.datetime | None = None, arg_prefix: tuple[str, str] | None = None,
              arg_in: tuple[str, list[str]] | None = None,
              exempt_tools: list[str] | None = None) -> str:
    """Append a block that can only add restrictions (checks)."""
    bis = Biscuit.from_base64(token, public_key)
    blk = BlockBuilder("")
    if tools is not None:
        if tools:
            alts = " or ".join(f"operation({{t{i}}})" for i in range(len(tools)))
            blk = BlockBuilder(f"check if {alts};", {f"t{i}": t for i, t in enumerate(tools)})
        else:
            blk = BlockBuilder("check if false;")
    if expires is not None:
        blk.merge(BlockBuilder("check if time($t), $t < {e};", {"e": expires.astimezone(UTC)}))
    ex = exempt_tools or []
    ex_src = "".join(f"operation({{x{i}}}) or " for i in range(len(ex)))
    ex_par = {f"x{i}": t for i, t in enumerate(ex)}
    if arg_prefix is not None:
        k, pre = arg_prefix
        blk.merge(BlockBuilder(f"check if {ex_src}arg({{k}}, $v), $v.starts_with({{p}});",
                               {"k": k, "p": pre, **ex_par}))
    if arg_in is not None:
        k, vals = arg_in
        if vals:
            alts = " or ".join(f"arg({{k}}, {{v{i}}})" for i in range(len(vals)))
            params = {"k": k, **{f"v{i}": v for i, v in enumerate(vals)}, **ex_par}
            blk.merge(BlockBuilder(f"check if {ex_src}{alts};", params))
        else:
            blk.merge(BlockBuilder("check if false;"))
    return bis.append(blk).to_base64()


def revocation_ids(token: str, public_key: PublicKey) -> list[str]:
    return list(Biscuit.from_base64(token, public_key).revocation_ids)


def verify(token: str, public_key: PublicKey, tool: str, args: dict,
           now: dt.datetime | None = None) -> bool:
    """True iff the token authorizes `tool` with `args` at `now`. Never raises on bad tokens."""
    try:
        bis = Biscuit.from_base64(token, public_key)
        a = AuthorizerBuilder(
            "allow if operation($o), right($o);", {}
        )
        lim = a.limits()  # default max_time is 1 ms: under CPU load it times out => spurious DENY
        lim.max_time = MAX_AUTH_TIME  # still bounded (DoS guard)
        a.set_limits(lim)
        a.add_fact(Fact("operation({o})", {"o": tool}))
        a.add_fact(Fact("time({t})", {"t": (now or dt.datetime.now(UTC)).astimezone(UTC)}))
        for k, v in args.items():
            a.add_fact(Fact("arg({k}, {v})", {"k": k, "v": v}))
        a.build(bis).authorize()
        return True
    except Exception:  # noqa: BLE001 - fail closed on any token error
        return False
