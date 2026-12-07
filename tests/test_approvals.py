import datetime as dt

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agentguard import tokens
from agentguard.approvals import Approvals
from agentguard.identity import ToolIdentity
from agentguard.policy import State, ToolCall

UTC = dt.UTC
T0 = dt.datetime.now(UTC)
EXP = T0 + dt.timedelta(hours=1)
CALL = ToolCall("fs/send_email", {"to": "a@x.io", "n": 1})


@pytest.fixture
def env():
    iss = tokens.Issuer.new()
    tok = iss.mint(["fs/send_email"], EXP)
    return iss.public_key, tok, State(), Approvals(ttl=60)


def approved(env, call=CALL, **kw):
    pub, tok, _st, ap = env
    rid = ap.request(call, tok, pub, T0, **kw)
    assert ap.resolve(rid, "alice", True, T0)
    return rid


def test_approved_then_single_use(env):
    pub, tok, st_, ap = env
    approved(env)
    assert ap.consume(CALL, tok, pub, st_, T0) is True
    assert ap.consume(CALL, tok, pub, st_, T0) is False


def test_pending_and_denied_not_consumable(env):
    pub, tok, st_, ap = env
    rid = ap.request(CALL, tok, pub, T0)
    assert ap.consume(CALL, tok, pub, st_, T0) is False
    assert ap.resolve(rid, "alice", False, T0)
    assert ap.consume(CALL, tok, pub, st_, T0) is False
    assert ap.resolve(rid, "alice", True, T0) is False  # already resolved


def test_bound_to_args(env):
    pub, tok, st_, ap = env
    approved(env)
    for args in ({"to": "evil@x.io", "n": 1}, {"to": "a@x.io", "n": 2}, {"to": "a@x.io"}):
        assert ap.consume(ToolCall(CALL.tool, args), tok, pub, st_, T0) is False
    assert ap.consume(CALL, tok, pub, st_, T0) is True


def test_bound_to_token_and_identity(env):
    pub, tok, st_, ap = env
    approved(env, identity=ToolIdentity.of("fs", "send_email", "d"))
    other = tokens.attenuate(tok, pub, tools=["fs/send_email"])  # different revocation ids
    assert ap.consume(CALL, other, pub, st_, T0) is False
    changed = ToolIdentity.of("fs", "send_email", "d2")
    assert ap.consume(CALL, tok, pub, st_, T0, identity=changed) is False
    assert ap.consume(CALL, tok, pub, st_, T0, identity=ToolIdentity.of("fs", "send_email", "d"))


def test_expiry_default_deny(env):
    pub, tok, st_, ap = env
    rid = ap.request(CALL, tok, pub, T0)
    assert ap.resolve(rid, "alice", True, T0 + dt.timedelta(seconds=61)) is False  # too late
    approved(env)
    assert ap.consume(CALL, tok, pub, st_, T0 + dt.timedelta(seconds=60)) is False


def test_revoked_after_approval_denied(env):
    pub, tok, st_, ap = env
    approved(env)
    st_.revoke(tokens.revocation_ids(tok, pub)[0])
    assert ap.consume(CALL, tok, pub, st_, T0) is False


def test_token_expired_at_consume(env):
    pub, tok, st_, _ap = env
    ap2 = Approvals(ttl=10 * 3600)
    rid = ap2.request(CALL, tok, pub, T0)
    ap2.resolve(rid, "alice", True, T0)
    assert ap2.consume(CALL, tok, pub, st_, EXP + dt.timedelta(seconds=1)) is False


def test_tampered_record(env):
    pub, tok, st_, ap = env
    rid = ap.request(CALL, tok, pub, T0)
    ap.db.execute("update approvals set status='approved' where id=?", (rid,))  # forged approval
    assert ap.consume(CALL, tok, pub, st_, T0) is False
    approved(env)
    ap.db.execute("update approvals set expires=expires+1e9 where status='approved'")  # extended ttl
    assert ap.consume(CALL, tok, pub, st_, T0) is False
    # replay: consume once, reset flag out of band, must fail
    ap.db.execute("delete from approvals")
    approved(env)
    assert ap.consume(CALL, tok, pub, st_, T0)
    ap.db.execute("update approvals set consumed=0")
    assert ap.consume(CALL, tok, pub, st_, T0) is False


def test_fail_closed_on_garbage(env):
    pub, _tok, st_, ap = env
    assert ap.consume(CALL, "garbage", pub, st_, T0) is False
    assert ap.consume(ToolCall("x", {"a": [1]}), "garbage", pub, st_, T0) is False
    assert ap.resolve("nope", "alice", True, T0) is False
    assert ap.resolve("nope", "", True, T0) is False


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.dictionaries(st.text("abc", min_size=1, max_size=3), st.integers(0, 5), min_size=1, max_size=3),
       st.dictionaries(st.text("abc", min_size=1, max_size=3), st.integers(0, 5), min_size=1, max_size=3))
def test_only_exact_args_consume(env, a, b):
    pub, tok, st_, ap = env
    ap = Approvals()
    rid = ap.request(ToolCall("fs/send_email", a), tok, pub, T0)
    ap.resolve(rid, "alice", True, T0)
    assert ap.consume(ToolCall("fs/send_email", b), tok, pub, st_, T0) is (a == b)


def test_evaluate_wired_approvals(env):
    from agentguard.policy import Decision, Rules, evaluate
    pub, tok, st_, ap = env
    r = Rules(approve_tools=frozenset({CALL.tool}))
    ev = lambda call=CALL, a=ap, **kw: evaluate(call, tok, pub, st_, r, T0, approvals=a, **kw).decision
    assert ev() == Decision.APPROVE                       # no approval -> default deny
    assert evaluate(CALL, tok, pub, st_, r, T0).decision == Decision.APPROVE  # no approvals object -> never ALLOW
    rid = ap.request(CALL, tok, pub, T0)
    assert ev() == Decision.APPROVE                       # pending
    ap.resolve(rid, "alice", True, T0)
    assert ev(ToolCall(CALL.tool, {"to": "evil@x.io", "n": 1})) == Decision.APPROVE  # bound to args
    assert ev() == Decision.ALLOW
    assert ev() == Decision.APPROVE                       # single use
    # DENY still wins: approved call with a risk layer saying DENY, or revoked token
    approved(env)
    assert evaluate(CALL, tok, pub, st_, r, T0, risk=lambda c, rid: Decision.DENY, approvals=ap).decision == Decision.DENY
    st_.revoke(tokens.revocation_ids(tok, pub)[0])
    assert ev() == Decision.DENY


def test_approval_not_spent_when_budget_exhausted(env):
    from agentguard.policy import Decision, Rules, evaluate
    pub, tok, st_, ap = env
    r = Rules(approve_tools=frozenset({CALL.tool}), max_calls=1)
    evaluate(ToolCall(CALL.tool, {"x": 1}), tok, pub, st_, r, T0)  # burns the only budget unit
    approved(env)
    assert evaluate(CALL, tok, pub, st_, r, T0, approvals=ap).decision == Decision.DENY
    assert ap.consume(CALL, tok, pub, st_, T0) is True  # approval still intact


def test_approvals_broken_fails_closed(env):
    from agentguard.policy import Decision, Rules, evaluate
    pub, tok, st_, _ = env
    class Bad:
        def consume(self, *a, **k): raise RuntimeError("x")
    r = Rules(approve_tools=frozenset({CALL.tool}))
    assert evaluate(CALL, tok, pub, st_, r, T0, approvals=Bad()).decision == Decision.DENY
