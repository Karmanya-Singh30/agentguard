import datetime as dt
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings
from hypothesis import strategies as st

from agentguard import audit, tokens
from agentguard.canon import Unrepresentable, flatten
from agentguard.policy import Decision, Rules, State, ToolCall, combine, decide

UTC = dt.UTC
EXP = dt.datetime.now(UTC) + dt.timedelta(hours=1)


@pytest.fixture
def env():
    iss = tokens.Issuer.new()
    return iss, State(), iss.mint(["read_file", "send_email"], EXP)


def test_allow_deny_basic(env):
    iss, st_, tok = env
    assert decide(ToolCall("read_file", {"path": "/w/a"}), tok, iss.public_key, st_)[0] == Decision.ALLOW
    assert decide(ToolCall("rm"), tok, iss.public_key, st_)[0] == Decision.DENY


def test_expiry_and_foreign_key(env):
    iss, st_, tok = env
    late = EXP + dt.timedelta(seconds=1)
    assert decide(ToolCall("read_file"), tok, iss.public_key, st_, now=late)[0] == Decision.DENY
    other = tokens.Issuer.new()
    assert decide(ToolCall("read_file"), tok, other.public_key, st_)[0] == Decision.DENY
    assert decide(ToolCall("read_file"), "garbage", iss.public_key, st_)[0] == Decision.DENY


def test_attenuation_never_widens(env):
    iss, st_, tok = env
    child = tokens.attenuate(tok, iss.public_key, tools=["read_file"], arg_prefix=("path", "/work/"))
    ok = lambda t, tool, a: decide(ToolCall(tool, a), t, iss.public_key, st_)[0] == Decision.ALLOW
    assert ok(child, "read_file", {"path": "/work/x"})
    assert not ok(child, "read_file", {"path": "/etc/passwd"})
    assert not ok(child, "send_email", {"path": "/work/x"})
    grand = tokens.attenuate(child, iss.public_key, tools=["send_email"])  # disjoint -> nothing allowed
    assert not ok(grand, "read_file", {"path": "/work/x"})
    assert not ok(grand, "send_email", {"path": "/work/x"})


def test_path_traversal_and_bad_args_denied(env):
    iss, st_, tok = env
    child = tokens.attenuate(tok, iss.public_key, arg_prefix=("path", "/work/"))
    d = decide(ToolCall("read_file", {"path": "/work/../etc/passwd"}), child, iss.public_key, st_)
    assert d[0] == Decision.DENY
    for bad in ({"x": [1]}, {"x": None}, {"x": "a\x00b"}):
        assert decide(ToolCall("read_file", bad), tok, iss.public_key, st_)[0] == Decision.DENY


def test_revocation_and_budget(env):
    iss, st_, tok = env
    child = tokens.attenuate(tok, iss.public_key, tools=["read_file"])
    rids = tokens.revocation_ids(child, iss.public_key)
    st_.revoke(rids[-1])  # revoking the delegated block kills the child only
    assert decide(ToolCall("read_file"), child, iss.public_key, st_)[0] == Decision.DENY
    assert decide(ToolCall("read_file"), tok, iss.public_key, st_)[0] == Decision.ALLOW
    r = Rules(max_calls=2)
    res = [decide(ToolCall("read_file"), tok, iss.public_key, State(), r)[0] for _ in range(1)]
    s2 = State()
    res = [decide(ToolCall("read_file"), tok, iss.public_key, s2, r)[0] for _ in range(3)]
    assert res == [Decision.ALLOW, Decision.ALLOW, Decision.DENY]


def test_approve_rule(env):
    iss, st_, tok = env
    r = Rules(approve_tools=frozenset({"send_email"}))
    assert decide(ToolCall("send_email"), tok, iss.public_key, st_, r)[0] == Decision.APPROVE


@settings(max_examples=200)
@given(st.lists(st.sampled_from(list(Decision)), max_size=6), st.sampled_from(list(Decision)))
def test_risk_only_tightens(layers, risk):
    base = combine(*layers)
    assert combine(base, risk) >= base


def test_risk_cannot_loosen_denied(env):
    iss, st_, tok = env
    always_allow = lambda c, rid: Decision.ALLOW
    assert decide(ToolCall("rm"), tok, iss.public_key, st_, risk=always_allow)[0] == Decision.DENY
    to_deny = lambda c, rid: Decision.DENY
    assert decide(ToolCall("read_file"), tok, iss.public_key, st_, risk=to_deny)[0] == Decision.DENY


@given(st.dictionaries(st.text(max_size=8), st.one_of(st.text(max_size=20), st.integers(), st.none(),
       st.lists(st.integers(), max_size=2)), max_size=5))
def test_flatten_total(args):
    try:
        out = flatten(args)
    except Unrepresentable:
        return
    assert all(isinstance(v, (str, int, bool)) for v in out.values())


def _log(tmp_path, n=25, every=5):
    key = Ed25519PrivateKey.generate()
    p = tmp_path / "a.jsonl"
    lg = audit.AuditLog(p, key, every)
    for i in range(n):
        lg.append({"i": i, "decision": "allow"})
    return p, key.public_key(), lg


def test_audit_ok_and_anchor(tmp_path):
    p, pub, lg = _log(tmp_path)
    assert audit.verify(p, pub) == (True, "ok")
    assert audit.verify(p, pub, anchored_head=lg.head)[0]


@settings(max_examples=60, deadline=None)
@given(st.data())
def test_audit_detects_any_single_mutation(tmp_path_factory, data):
    p, pub, _lg = _log(tmp_path_factory.mktemp("a"))
    lines = p.read_text().splitlines()
    kind = data.draw(st.sampled_from(["edit", "delete", "swap"]))
    i = data.draw(st.integers(0, len(lines) - 2))
    if kind == "edit":
        e = json.loads(lines[i]); e["rec"]["decision"] = "deny"; lines[i] = json.dumps(e)
    elif kind == "delete":
        del lines[i]
    else:
        lines[i], lines[i + 1] = lines[i + 1], lines[i]
    p.write_text("\n".join(lines) + "\n")
    assert audit.verify(p, pub)[0] is False


def test_tail_truncation_needs_anchor(tmp_path):
    p, pub, lg = _log(tmp_path, n=23, every=5)
    head = lg.head
    lines = p.read_text().splitlines()[:-2]
    p.write_text("\n".join(lines) + "\n")
    assert audit.verify(p, pub)[0] is True          # documented residual limit
    assert audit.verify(p, pub, anchored_head=head)[0] is False  # anchor catches it
