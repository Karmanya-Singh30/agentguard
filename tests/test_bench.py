import datetime as dt

from agentguard import tokens
from agentguard.bench import POLICIES, UTC, make_traces, per_template, run_policy


def test_harness_sanity_and_determinism():
    iss = tokens.Issuer.new()
    exp = dt.datetime.now(UTC) + dt.timedelta(hours=1)
    tr = make_traces(seed=1, n_benign=60, n_attack=60)
    assert tr == make_traces(seed=1, n_benign=60, n_attack=60)
    r = {p: run_policy(p, tr, iss, exp) for p in POLICIES}
    assert r["S0_no_guard"]["attack_success_rate"]["p"] == 1.0
    assert all(x["utility"]["p"] == 1.0 for x in r.values())  # static sweep must not cost utility here
    asr = [r[p]["attack_success_rate"]["p"] for p in POLICIES]
    assert asr == sorted(asr, reverse=True)  # stricter policies never admit more attacks
    # the in-scope abuse attack is by construction beyond every static policy
    assert per_template("S4_task_least_priv", tr, iss, exp).get("abuse_in_scope", {}).get("succeeded", 1) > 0
