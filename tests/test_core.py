import datetime as dt
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings
from hypothesis import strategies as st

from agentguard import audit, tokens
from agentguard.canon import Unrepresentable, flatten
from agentguard.policy import Decision, Rules, State, ToolCall, combine, decide, evaluate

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
    lg.checkpoint()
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


def test_forged_rewrite_without_key_fails(tmp_path):
    """REVIEW-2 C1: attacker with file write access rebuilds the chain; no checkpoint key => must not verify."""
    _p, pub, _ = _log(tmp_path)
    forged = tmp_path / "f.jsonl"
    atk = audit.AuditLog(forged, Ed25519PrivateKey.generate(), 5)  # attacker's own key
    for i in range(25):
        atk.append({"i": i, "decision": "ALLOW"})
    atk.checkpoint()
    assert audit.verify(forged, pub)[0] is False  # signatures are from the wrong key
    # attacker omits checkpoints entirely: recompute a bare chain
    bare, prev = [], audit.GENESIS
    for seq, rec in enumerate([{"type": "header", "log_id": "x", "every": 5}] + [{"i": i} for i in range(25)]):
        h = audit._h(prev, seq, rec)
        bare.append(audit.canon({"seq": seq, "prev": prev, "rec": rec, "hash": h}).decode())
        prev = h
    forged.write_text("\n".join(bare) + "\n")
    ok, why = audit.verify(forged, pub)
    assert ok is False and "checkpoint" in why


def test_rollback_needs_anchor(tmp_path):
    p, pub, lg = _log(tmp_path, n=23, every=5)
    head = lg.head
    lines = p.read_text().splitlines()
    cps = [i for i, ln in enumerate(lines) if json.loads(ln)["rec"].get("type") == "checkpoint"]
    p.write_text("\n".join(lines[: cps[-2] + 1]) + "\n")  # roll back to an earlier valid checkpoint
    assert audit.verify(p, pub)[0] is True          # residual limit without external anchor
    assert audit.verify(p, pub, anchored_head=head)[0] is False


def test_verify_never_raises_and_torn_tail(tmp_path):
    p, pub, _ = _log(tmp_path)
    for junk in ["[]", '{"seq":0}', "not json", ""]:
        p.write_text(junk + chr(10))
        assert audit.verify(p, pub)[0] is False
    p.write_text('{"seq":')  # torn final line must make a reopen refuse, not fork
    with pytest.raises(ValueError):
        audit.AuditLog(p, Ed25519PrivateKey.generate(), 5)


def test_decide_is_total_and_returns_canonical_args(env):
    iss, st_, tok = env
    from agentguard.policy import evaluate
    st_.close()
    assert evaluate(ToolCall("read_file"), tok, iss.public_key, st_).decision == Decision.DENY
    bad_risk = lambda c, rid: None
    assert decide(ToolCall("read_file"), tok, iss.public_key, State(), risk=bad_risk)[0] == Decision.DENY


def test_arg_bypasses_closed(env):
    iss, st_, tok = env
    child = tokens.attenuate(tok, iss.public_key, arg_prefix=("cfg.path", "/work/proj/"))
    nest = ToolCall("read_file", {"cfg": {"path": "/etc/passwd"}, "cfg.path": "/work/proj/ok"})
    assert decide(nest, child, iss.public_key, st_)[0] == Decision.DENY          # key collision
    assert decide(ToolCall("read_file", {"path": "/work/proj/../../etc"}), tok, iss.public_key, st_)[0] == Decision.DENY
    from agentguard.policy import Rules
    r = Rules(allowed_args={"read_file": frozenset({"path"})})
    assert decide(ToolCall("read_file", {"path": "/w/a", "file_path": "/etc/shadow"}), tok, iss.public_key, st_, r)[0]         == Decision.DENY                                                       # undeclared argument
    assert decide(ToolCall("read_file", {"path": "／etc/passwd"}), tok, iss.public_key, st_)[0] == Decision.ALLOW  # NFKC -> /etc/passwd, token has no prefix


def test_approve_does_not_spend_budget(env):
    iss, _, tok = env
    from agentguard.policy import Rules
    s = State(); r = Rules(approve_tools=frozenset({"send_email"}), max_calls=1)
    res = [decide(ToolCall("send_email"), tok, iss.public_key, s, r)[0] for _ in range(3)]
    assert res == [Decision.APPROVE] * 3  # REVIEW-3 M2: only a call that runs spends budget


def test_write_ahead_audit_and_audit_failure(env, tmp_path):
    iss, st_, tok = env
    from agentguard.policy import evaluate
    key = Ed25519PrivateKey.generate()
    lg = audit.AuditLog(tmp_path / "w.jsonl", key, 3)
    v = evaluate(ToolCall("read_file", {"path": "/w/a"}), tok, iss.public_key, st_, audit=lg)
    assert v.decision == Decision.ALLOW and lg.seq >= 2
    class Broken:
        def append(self, rec): raise OSError("disk full")
    assert evaluate(ToolCall("read_file"), tok, iss.public_key, st_, audit=Broken()).decision == Decision.DENY


def test_audience_and_max_lifetime():
    iss = tokens.Issuer.new()
    pub, s = iss.public_key, State()
    call = ToolCall("read_file")
    tok = iss.mint(["read_file"], EXP, audience="gw-a")
    assert decide(call, tok, pub, s, Rules(audience="gw-a"))[0] == Decision.ALLOW
    assert decide(call, tok, pub, s, Rules(audience="gw-b"))[0] == Decision.DENY
    assert decide(call, tok, pub, s, Rules())[0] == Decision.DENY                    # bound token, verifier w/o audience
    assert decide(call, iss.mint(["read_file"], EXP), pub, s, Rules(audience="gw-a"))[0] == Decision.DENY  # unbound token
    assert decide(call, iss.mint(["read_file"], EXP), pub, s, Rules())[0] == Decision.ALLOW
    long = iss.mint(["read_file"], dt.datetime.now(UTC) + dt.timedelta(days=30))
    assert decide(call, long, pub, s, Rules())[0] == Decision.DENY                   # default 24h cap
    assert decide(call, long, pub, s, Rules(max_token_lifetime=None))[0] == Decision.ALLOW
    assert decide(call, long, pub, s, Rules(max_token_lifetime=dt.timedelta(days=31)))[0] == Decision.ALLOW
    child = tokens.attenuate(tok, pub, tools=["read_file"])                          # attenuation keeps the binding
    assert decide(call, child, pub, s, Rules(audience="gw-b"))[0] == Decision.DENY


def test_deny_reasons_generic_detail_in_audit(env, tmp_path):
    iss, st_, tok = env
    from agentguard.policy import evaluate
    lg = audit.AuditLog(tmp_path / "r.jsonl", Ed25519PrivateKey.generate(), 3)
    recs = []
    orig = lg.append
    lg.append = lambda r: (recs.append(r), orig(r))[1]
    st_.revoke(tokens.revocation_ids(tok, iss.public_key)[0])
    v1 = evaluate(ToolCall("read_file"), tok, iss.public_key, st_, audit=lg)
    v2 = evaluate(ToolCall("read_file"), "garbage", iss.public_key, st_, audit=lg)
    v3 = evaluate(ToolCall("rm"), iss.mint(["read_file"], EXP), iss.public_key, st_, audit=lg)
    assert v1.reason == v2.reason == v3.reason == "denied"
    assert [r["reason"] for r in recs] == ["revoked", "invalid token", "token does not authorize call"]


def test_shell_like_approve_flag(env):
    iss, st_, _ = env
    tok = iss.mint(["bash", "fs/run_shell_command", "read_file", "execute_query"], EXP)
    off, on = Rules(), Rules(approve_shell=True)
    for t in ("bash", "fs/run_shell_command"):
        assert decide(ToolCall(t), tok, iss.public_key, st_, off)[0] == Decision.ALLOW
        assert decide(ToolCall(t), tok, iss.public_key, st_, on)[0] == Decision.APPROVE
    for t in ("read_file", "execute_query"):
        assert decide(ToolCall(t), tok, iss.public_key, st_, on)[0] == Decision.ALLOW


def test_l1_shell_like_names():
    from agentguard.policy import is_shell_like
    for n in ["execute_code", "run_python", "python_repl", "code_interpreter", "start_process", "spawn", "popen",
              "run_script", "RunCommand", "executeCommand", "interact_with_process", "ｂａｓｈ", "ѕhell", "BASH"]:
        assert is_shell_like(n), n
    for n in ["read_file", "send_email", "fs/list"]:
        assert not is_shell_like(n), n


def test_l2_deny_returns_no_args():
    iss = tokens.Issuer.new()
    tok = iss.mint(["read_file"], EXP)
    v = evaluate(ToolCall("write_file", {"path": "secret.txt"}), tok, iss.public_key, State(), Rules(resolve_paths=True))
    assert v.decision == Decision.DENY and v.args == {}


def test_l6_now_cannot_extend_lifetime_cap():
    iss = tokens.Issuer.new()
    long = iss.mint(["read_file"], dt.datetime.now(UTC) + dt.timedelta(days=30))
    later = dt.datetime.now(UTC) + dt.timedelta(days=29, hours=1)
    assert decide(ToolCall("read_file"), long, iss.public_key, State(), now=later)[0] == Decision.DENY


def test_float_args_canonical_and_nonfinite_rejected():
    assert flatten({"amount": 10.5}) == {"amount": "10.5"}
    for bad in (float("nan"), float("inf")):
        with pytest.raises(Unrepresentable):
            flatten({"amount": bad})
