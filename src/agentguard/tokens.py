"""Biscuit capability tokens: mint, attenuate, verify (ADR-001, ADR-008)."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from biscuit_auth import (
    AuthorizerBuilder,
    Biscuit,
    BiscuitBuilder,
    BlockBuilder,
    Check,
    Fact,
    KeyPair,
    PublicKey,
)

from .canon import PATH_SUFFIXES, _is_path_key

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

    def mint(self, tools: list[str], expires: dt.datetime, agent: str = "agent",
             audience: str | None = None) -> str:
        """`expiry` is also stored as an authority fact so verifiers can cap token lifetime.
        With `audience`, the token only verifies at a verifier configured with that same audience."""
        b = BiscuitBuilder(
            "agent({a}); expiry({exp}); check if time($t), $t < {exp};",
            {"a": agent, "exp": expires.astimezone(UTC)},
        )
        if audience is not None:
            b.add_fact(Fact("audience({a})", {"a": audience}))
            b.add_check(Check("check if presented_audience({a})", {"a": audience}))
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
        url = "://" in pre and not pre.lower().startswith("file:")
        if ("/" in pre or "\\" in pre) and not url and not _is_path_key(k):  # '..' is only rejected for path keys
            raise ValueError(f"path prefix on {k!r}: use a key ending in one of {PATH_SUFFIXES}")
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
           now: dt.datetime | None = None, audience: str | None = None,
           max_lifetime: dt.timedelta | None = None) -> bool:
    """True iff the token authorizes `tool` with `args` at `now`. Never raises on bad tokens.
    `audience`: this verifier's identity; the token must carry the same audience fact.
    `max_lifetime`: token expiry must be within (real clock now)+max_lifetime; a caller-supplied `now` cannot
    extend it (REVIEW-3 L6). Tokens without an `expiry` fact fail (minted before ADR-016: re-mint them)."""
    try:
        bis = Biscuit.from_base64(token, public_key)
        t_now = (now or dt.datetime.now(UTC)).astimezone(UTC)
        src, params = "allow if operation($o), right($o);", {}
        if audience is not None:
            src += " check if audience({aud});"
            params["aud"] = audience
        if max_lifetime is not None:
            src += " check if expiry($e), $e <= {cut};"
            params["cut"] = dt.datetime.now(UTC) + max_lifetime
        a = AuthorizerBuilder(src, params)
        if audience is not None:
            a.add_fact(Fact("presented_audience({a})", {"a": audience}))
        lim = a.limits()  # default max_time is 1 ms: under CPU load it times out => spurious DENY
        lim.max_time = MAX_AUTH_TIME  # still bounded (DoS guard)
        a.set_limits(lim)
        a.add_fact(Fact("operation({o})", {"o": tool}))
        a.add_fact(Fact("time({t})", {"t": t_now}))
        for k, v in args.items():
            a.add_fact(Fact("arg({k}, {v})", {"k": k, "v": v}))
        a.build(bis).authorize()
        return True
    except Exception:  # noqa: BLE001 - fail closed on any token error
        return False
