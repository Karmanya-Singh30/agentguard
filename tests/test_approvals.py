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
    rid = ap.request(call, tok, pub, T0, requester="agent-1", **kw)
    assert ap.resolve(rid, "alice", True, T0)
    return rid


def test_approved_then_single_use(env):
    pub, tok, st_, ap = env
    approved(env)
    assert ap.consume(CALL, tok, pub, st_, T0) is True
    assert ap.consume(CALL, tok, pub, st_, T0) is False


def test_pending_and_denied_not_consumable(env):
    pub, tok, st_, ap = env
    rid = ap.request(CALL, tok, pub, T0, requester="agent-1")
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
    rid = ap.request(CALL, tok, pub, T0, requester="agent-1")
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
    rid = ap2.request(CALL, tok, pub, T0, requester="agent-1")
    ap2.resolve(rid, "alice", True, T0)
    assert ap2.consume(CALL, tok, pub, st_, EXP + dt.timedelta(seconds=1)) is False


def test_tampered_record(env):
    pub, tok, st_, ap = env
    rid = ap.request(CALL, tok, pub, T0, requester="agent-1")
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
    rid = ap.request(ToolCall("fs/send_email", a), tok, pub, T0, requester="agent-1")
    ap.resolve(rid, "alice", True, T0)
    assert ap.consume(ToolCall("fs/send_email", b), tok, pub, st_, T0) is (a == b)


def test_evaluate_wired_approvals(env):
    from agentguard.policy import Decision, Rules, evaluate
    pub, tok, st_, ap = env
    r = Rules(approve_tools=frozenset({CALL.tool}))
    ev = lambda call=CALL, a=ap, **kw: evaluate(call, tok, pub, st_, r, T0, approvals=a, **kw).decision
    assert ev() == Decision.APPROVE                       # no approval -> default deny
    assert evaluate(CALL, tok, pub, st_, r, T0).decision == Decision.APPROVE  # no approvals object -> never ALLOW
    rid = ap.request(CALL, tok, pub, T0, requester="agent-1")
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
    assert evaluate(CALL, tok, pub, st_, Rules(max_calls=1), T0).decision == Decision.ALLOW  # burns the only unit
    approved(env)
    assert evaluate(CALL, tok, pub, st_, r, T0, approvals=ap).decision == Decision.DENY
    assert ap.consume(CALL, tok, pub, st_, T0) is True  # approval still intact


def test_approvals_broken_fails_closed(env):
    from agentguard.policy import Decision, Rules, evaluate
    pub, tok, st_, _ = env
    class Bad:
        def consume_info(self, *a, **k): raise RuntimeError("x")
    r = Rules(approve_tools=frozenset({CALL.tool}))
    assert evaluate(CALL, tok, pub, st_, r, T0, approvals=Bad()).decision == Decision.DENY


def _rules(**kw):
    from agentguard.policy import Rules
    return Rules(approve_tools=frozenset({CALL.tool}), **kw)


def test_m2_approved_call_spends_budget_once(env):
    from agentguard.policy import Decision, evaluate
    pub, tok, st_, ap = env
    r = _rules(max_calls=1)
    v = evaluate(CALL, tok, pub, st_, r, T0, approvals=ap)
    assert v.decision == Decision.APPROVE                      # asking costs no budget
    ap.resolve(ap.request(CALL, tok, pub, T0, requester="agent-1"), "alice", True, T0)
    assert evaluate(CALL, tok, pub, st_, r, T0, approvals=ap).decision == Decision.ALLOW
    ap.resolve(ap.request(CALL, tok, pub, T0, requester="agent-1"), "alice", True, T0)
    assert evaluate(CALL, tok, pub, st_, r, T0, approvals=ap).decision == Decision.DENY  # budget really spent once


def test_m1_binds_resolved_args(env, tmp_path, monkeypatch):
    from agentguard.policy import Decision, evaluate
    pub, _tok, st_, ap = env
    tok = tokens.Issuer.new()  # fresh issuer: need a matching pub
    pub = tok.public_key
    t = tok.mint(["write_file"], EXP)
    a, b = tmp_path / "A", tmp_path / "B"
    a.mkdir(); b.mkdir()
    call = ToolCall("write_file", {"path": "x.txt"})
    r = _rules_for("write_file", resolve_paths=True)
    monkeypatch.chdir(a)
    v = evaluate(call, t, pub, st_, r, T0, approvals=ap)
    assert v.decision == Decision.APPROVE
    ap.resolve(ap.request(call, t, pub, T0, requester="agent-1", bound=v.binding), "alice", True, T0)
    monkeypatch.chdir(b)  # resolution context changes after approval
    assert evaluate(call, t, pub, st_, r, T0, approvals=ap).decision == Decision.APPROVE
    monkeypatch.chdir(a)
    out = evaluate(call, t, pub, st_, r, T0, approvals=ap)
    assert out.decision == Decision.ALLOW and out.args["path"].endswith("x.txt") and a.as_posix() in out.args["path"]


def _rules_for(tool, **kw):
    from agentguard.policy import Rules
    return Rules(approve_tools=frozenset({tool}), **kw)


def test_l3_approver_must_differ_from_requester(env):
    pub, tok, _st, ap = env
    rid = ap.request(CALL, tok, pub, T0, requester="Agent-1")
    assert ap.resolve(rid, "agent-1", True, T0) is False       # same id (case/NFKC-insensitive)
    assert ap.resolve(rid, "alice", True, T0) is True
    with pytest.raises(ValueError):
        ap.request(CALL, tok, pub, T0, requester="")


def test_l3_audit_records_approval_id_and_approver(env):
    from agentguard.policy import evaluate
    pub, tok, st_, ap = env
    rid = approved(env)
    recs = []
    class L:
        def append(self, r): recs.append(r)
    assert evaluate(CALL, tok, pub, st_, _rules(), T0, audit=L(), approvals=ap).decision == 0
    assert f"id={rid}" in recs[0]["reason"] and "approver=alice" in recs[0]["reason"]


def test_l4_audit_failure_restores_approval(env):
    from agentguard.policy import Decision, evaluate
    pub, tok, st_, ap = env
    approved(env)
    class Bad:
        def append(self, r): raise OSError("disk")
    r = _rules(max_calls=1)
    assert evaluate(CALL, tok, pub, st_, r, T0, audit=Bad(), approvals=ap).decision == Decision.DENY
    assert evaluate(CALL, tok, pub, st_, r, T0, approvals=ap).decision == Decision.ALLOW  # approval + budget intact


def test_l5_binding_exposed_and_identity_mismatch_stays_approve(env):
    from agentguard.policy import Decision, evaluate
    pub, tok, st_, ap = env
    ident = ToolIdentity.of("fs", "send_email", "d")
    from agentguard.identity import ToolRegistry
    reg = ToolRegistry()
    v = evaluate(CALL, tok, pub, st_, _rules(), T0, registry=reg, identity=ident)
    assert v.decision == Decision.APPROVE and v.binding
    ap.resolve(ap.request(CALL, tok, pub, T0, requester="agent-1"), "alice", True, T0)  # no identity: mismatch
    assert evaluate(CALL, tok, pub, st_, _rules(), T0, registry=reg, identity=ident, approvals=ap).decision == Decision.APPROVE
    ap.resolve(ap.request(CALL, tok, pub, T0, requester="agent-1", bound=v.binding), "alice", True, T0)
    assert evaluate(CALL, tok, pub, st_, _rules(), T0, registry=reg, identity=ident, approvals=ap).decision == Decision.ALLOW


def test_concurrent_consume_single_winner(env, tmp_path):
    import threading
    pub, tok, _st, _ap = env
    db, key = str(tmp_path / "a.db"), b"k" * 32
    seed = Approvals(db, key=key)
    seed.resolve(seed.request(CALL, tok, pub, T0, requester="agent-1"), "alice", True, T0)
    wins = []
    def go():
        wins.append(Approvals(db, key=key).consume(CALL, tok, pub, State(), T0))
    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert wins.count(True) == 1
