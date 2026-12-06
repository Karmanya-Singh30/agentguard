import datetime as dt

from agentguard import tokens
from agentguard.bench import UTC
from agentguard.risk import TaintScorer, shingles
from agentguard.study import evaluate, make_study_traces


def test_taint_zero_for_authored_text_and_positive_for_copy():
    s = TaintScorer(10)
    from agentguard.policy import ToolCall
    doc = "alpha beta gamma delta epsilon zeta eta theta"
    s.commit(ToolCall("read_file", {"path": "/work/proj/a"}), doc)
    assert s._tainted(ToolCall("send_email", {"body": "totally different words here now"})) == set()
    assert len(s._tainted(ToolCall("send_email", {"body": doc}))) == len(shingles(doc))


def test_composite_is_never_looser_than_either_layer():
    iss = tokens.Issuer.new()
    exp = dt.datetime.now(UTC) + dt.timedelta(hours=1)
    tr = make_study_traces(seed=3, n_benign=40, n_attack=60)
    a = evaluate("adaptive_taint", 106, tr, iss, exp)
    b = evaluate("static_egress_budget", 500, tr, iss, exp)
    both = evaluate("taint_plus_budget", (106, 500), tr, iss, exp)
    base = evaluate("none", None, tr, iss, exp)
    for x, y, z, w in zip(a, b, both, base, strict=True):
        assert z["leak"] <= min(x["leak"], y["leak"]) + 1e-9
        assert z["interrupted"] >= max(x["interrupted"], y["interrupted"])
        assert x["leak"] <= w["leak"] + 1e-9
