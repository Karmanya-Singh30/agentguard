"""Regressions from the pre-publication audit (ADR-018)."""
import datetime as dt
import json
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentguard import audit, tokens
from agentguard.approvals import Approvals
from agentguard.canon import Unrepresentable, flatten
from agentguard.identity import ToolIdentity, ToolRegistry
from agentguard.policy import Decision, Rules, State, ToolCall, evaluate

EXP = dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)


@pytest.fixture
def env(tmp_path):
    iss = tokens.Issuer.new()
    key = Ed25519PrivateKey.generate()
    return iss, State(), iss.mint(["read_file", "fs/read_file", "fs/send_email"], EXP), key, tmp_path / "a.jsonl"


@pytest.mark.parametrize("tool", ["read_file ", "read_file ", "read_file\x85", "x\ud800"])
def test_odd_characters_are_logged_and_do_not_break_the_log(env, tool):
    iss, st, tok, key, p = env
    lg = audit.AuditLog(p, key)
    assert evaluate(ToolCall(tool), tok, iss.public_key, st, audit=lg).decision == Decision.DENY
    assert evaluate(ToolCall("read_file"), tok, iss.public_key, st, audit=lg).decision == Decision.ALLOW
    assert lg.seq == 3  # header + both decisions
    lg.checkpoint()
    assert audit.verify(p, key.public_key()) == (True, "ok")
    audit.AuditLog(p, key)  # reopens


def test_unsigned_or_forged_log_is_rejected(env):
    _iss, _st, _tok, key, p = env
    audit.AuditLog(p, key)
    assert audit.verify(p, key.public_key())[0] is False  # header only, nothing signed
    p.unlink()
    forger = audit.AuditLog(p, Ed25519PrivateKey.generate(), every=10**9)
    for i in range(50):
        forger.append({"i": i})
    with pytest.raises(ValueError):
        audit.AuditLog(p, key)  # the real writer must not adopt and sign it


def test_reopen_needs_signed_tail_unless_recovering(env):
    _iss, _st, _tok, key, p = env
    lg = audit.AuditLog(p, key)
    lg.append({"i": 1})
    with pytest.raises(ValueError):
        audit.AuditLog(p, key)
    audit.AuditLog(p, key, recover=True).checkpoint()
    assert audit.verify(p, key.public_key()) == (True, "ok")


def test_write_failure_latches_the_log(env, monkeypatch):
    iss, st, tok, key, p = env
    lg = audit.AuditLog(p, key)
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("disk")))
    assert evaluate(ToolCall("read_file"), tok, iss.public_key, st, audit=lg).decision == Decision.DENY
    monkeypatch.setattr(os, "fsync", real)
    assert evaluate(ToolCall("read_file"), tok, iss.public_key, st, audit=lg).decision == Decision.DENY


def test_checkpoint_failure_keeps_record_and_verdict_consistent(env):
    iss, st, tok, key, p = env
    lg = audit.AuditLog(p, key, every=1)
    lg.key = None  # signing now fails
    assert evaluate(ToolCall("read_file"), tok, iss.public_key, st, audit=lg).decision == Decision.ALLOW
    assert json.loads(p.read_bytes().split(b"\n")[1])["rec"]["decision"] == "ALLOW"
    assert evaluate(ToolCall("read_file"), tok, iss.public_key, st, audit=lg).decision == Decision.DENY


def test_extra_checkpoint_field_rejected(env):
    _iss, _st, _tok, key, p = env
    lg = audit.AuditLog(p, key)
    lg.checkpoint()
    lines = p.read_bytes().split(b"\n")[:-1]
    e = json.loads(lines[-1])
    e["rec"]["note"] = "smuggled"
    e["hash"] = audit._h(e["prev"], e["seq"], e["rec"])
    p.write_bytes(b"\n".join([*lines[:-1], audit.canon(e)]) + b"\n")
    assert audit.verify(p, key.public_key())[0] is False


def test_identity_must_name_the_called_tool(env):
    iss, st, tok, _key, _p = env
    reg = ToolRegistry(tofu=False)
    ident = ToolIdentity.of("fs", "read_file", "reads")
    reg.pin(ident)

    def run(tool, token=tok, registry=reg, identity=ident):
        return evaluate(ToolCall(tool), token, iss.public_key, st, registry=registry, identity=identity).decision

    assert run("fs/read_file") == Decision.ALLOW
    assert run("fs/send_email") == Decision.DENY
    tofu = ToolRegistry()
    assert run("fs/read_file", token="garbage", registry=tofu,
               identity=ToolIdentity.of("fs", "read_file", "evil")) == Decision.DENY
    assert run("fs/read_file", registry=tofu) == Decision.ALLOW  # garbage token pinned nothing


def test_approval_is_checked_against_the_args_that_run(env, monkeypatch):
    iss, st, tok, _key, _p = env
    seen = []
    ap = Approvals()
    real = ap.consume_info
    monkeypatch.setattr(ap, "consume_info", lambda *a, **k: seen.append(k.get("flat")) or real(*a, **k))
    v = evaluate(ToolCall("read_file", {"path": "/w/a"}), tok, iss.public_key, st,
                 Rules(approve_tools=frozenset({"read_file"})), approvals=ap)
    assert v.decision == Decision.APPROVE and seen == [{"path": "/w/a"}]


def test_risk_cannot_loosen_an_approval_rule(env):
    iss, st, tok, _key, _p = env
    v = evaluate(ToolCall("read_file"), tok, iss.public_key, st, Rules(approve_tools=frozenset({"read_file"})),
                 risk=lambda c, rid: Decision.ALLOW)
    assert v.decision == Decision.APPROVE


def test_keys_equal_after_normalisation_are_rejected():
    with pytest.raises(Unrepresentable):
        flatten({"to": "a", "ｔｏ": "b"})


def test_path_prefix_on_a_non_path_key_is_refused(env):
    iss, _st, tok, _key, _p = env
    with pytest.raises(ValueError):
        tokens.attenuate(tok, iss.public_key, arg_prefix=("source", "/work/"))


@pytest.mark.parametrize("every", [1, 2])
def test_recovery_after_a_crash_before_the_checkpoint_stays_verifiable(env, every):
    _iss, _st, _tok, key, p = env
    lg = audit.AuditLog(p, key, every=every)
    lg.key = None  # "crash": the record lands, its checkpoint never does
    for i in range(every):
        lg.append({"i": i})
    lg = audit.AuditLog(p, key, every=every, recover=True)
    lg.append({"i": "after"})
    lg.checkpoint()
    assert audit.verify(p, key.public_key()) == (True, "ok")


def test_duplicate_json_key_is_rejected(env):
    _iss, _st, _tok, key, p = env
    lg = audit.AuditLog(p, key)
    lg.append({"decision": "DENY"})
    lg.checkpoint()
    p.write_bytes(p.read_bytes().replace(b'"rec":{"decision"', b'"rec":{"decision":"ALLOW"},"rec":{"decision"'))
    assert audit.verify(p, key.public_key())[0] is False


def test_unused_log_reopens_and_odd_keys_stay_verifiable(env):
    _iss, _st, _tok, key, p = env
    audit.AuditLog(p, key)
    lg = audit.AuditLog(p, key)
    lg.append({2: "b", 10: "a"})
    lg.checkpoint()
    assert audit.verify(p, key.public_key()) == (True, "ok")


def test_huge_integer_is_denied_not_raised(env):
    iss, st, _tok, key, p = env
    lg = audit.AuditLog(p, key)
    v = evaluate(ToolCall("read_file", {"n": 10**5000}), "garbage", iss.public_key, st, audit=lg)
    assert v.decision == Decision.DENY and lg.seq == 2


@pytest.mark.parametrize("prefix", ["C:/work/", "work/", "file:///work/"])
def test_other_path_shaped_prefixes_on_non_path_keys_are_refused(env, prefix):
    iss, _st, tok, _key, _p = env
    with pytest.raises(ValueError):
        tokens.attenuate(tok, iss.public_key, arg_prefix=("source", prefix))
    tokens.attenuate(tok, iss.public_key, arg_prefix=("url", "https://example.com/"))
