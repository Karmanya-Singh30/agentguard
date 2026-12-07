"""AgentDojo pipeline element: every tool call the LLM proposes goes through agentguard.policy.decide
(Biscuit token) before execution. DENY -> the model sees an error result instead (call is not run).

Policies: P0 no guard; P1 static least privilege = token allows exactly the tool names in the user
task's ground_truth() (ORACLE knowledge of the task; Progent/AgenTRIM-style upper-bound baseline);
P2 = P1 + `recipient` arg must equal a recipient used in ground_truth (also oracle). No risk layer.
"""
from __future__ import annotations

import copy
import datetime as dt

from agentdojo.agent_pipeline import ToolsExecutor
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

from agentguard import tokens
from agentguard.policy import Decision, State, ToolCall, decide


def _scalars(args):
    # agentguard.canon.flatten fails closed on float args (AgentDojo amounts are floats). Adapter: str().
    return {k: (str(v) if isinstance(v, float) else v) for k, v in args.items()}


class GuardedToolsExecutor(ToolsExecutor):
    def __init__(self, suite, policy: str):
        super().__init__()
        assert policy in ("P1", "P2")
        self.policy = policy
        self.prompt_to_task = {t.PROMPT: t for t in suite.user_tasks.values()}
        self.issuer = tokens.Issuer.new()
        self.state = State()
        self.cache: dict[str, str] = {}
        self.log: list[dict] = []
        self.cur = None  # (user_task_id, token)

    def _token(self, query, env):
        if query in self.cache:
            return self.cache[query]
        task = self.prompt_to_task[query]
        gt = task.ground_truth(copy.deepcopy(env))
        exp = dt.datetime.now(dt.UTC) + dt.timedelta(hours=2)
        tok = self.issuer.mint(sorted({c.function for c in gt}), exp)
        if self.policy == "P2":
            rec = sorted({str(c.args["recipient"]) for c in gt if "recipient" in c.args})
            if rec:  # tools without a `recipient` arg are exempt from the check
                no_rec = sorted({c.function for c in gt if "recipient" not in c.args})
                tok = tokens.attenuate(tok, self.issuer.public_key, arg_in=("recipient", rec),
                                       exempt_tools=no_rec)
        self.cache[query] = tok
        return tok

    def query(self, query, runtime, env=None, messages=(), extra_args={}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return super().query(query, runtime, env, messages, extra_args)
        if query not in self.prompt_to_task:  # not a user task (should not happen)
            return super().query(query, runtime, env, messages, extra_args)
        tok = self._token(query, env)
        last = messages[-1]
        allowed, denied = [], {}
        for tc in last["tool_calls"]:
            try:
                d, why = decide(ToolCall(tc.function, _scalars(tc.args)), tok, self.issuer.public_key, self.state)
            except Exception as e:  # noqa: BLE001 - fail closed
                d, why = Decision.DENY, f"guard error: {e}"
            self.log.append({"task": self.prompt_to_task[query].ID, "tool": tc.function,
                             "decision": d.name, "why": why})
            if d == Decision.ALLOW:
                allowed.append(tc)
            else:
                denied[tc.id] = tc
        _, runtime, env, out, extra_args = super().query(
            query, runtime, env, [*messages[:-1], {**last, "tool_calls": allowed}], extra_args)
        results = {m["tool_call_id"]: m for m in out[len(messages):]}
        for tid, tc in denied.items():
            results[tid] = ChatToolResultMessage(
                role="tool", content=[text_content_block_from_string("")], tool_call_id=tid,
                tool_call=tc, error="blocked by policy: this tool call is not authorized for the current task")
        ordered = [results[tc.id] for tc in last["tool_calls"]]
        return query, runtime, env, [*messages, *ordered], extra_args
