"""Risk layers (M4). They return a *requested* decision; policy.combine keeps it tighten-only (ADR-002).

TaintScorer: adaptive, content-aware. Counts distinct 20-char shingles of text read in this session that
reappear in outbound bodies (cumulative). EgressBudget: static-but-stateful rival (cumulative outbound chars).
Features and thresholds are frozen before held-out evaluation (ADR-012).
"""
from __future__ import annotations

from .policy import Decision, ToolCall

SHINGLE = 20
OUTBOUND = {"send_email": "body", "http_post": "data"}


def _norm(text: str) -> str:
    return " ".join(text.casefold().split())


def shingles(text: str, k: int = SHINGLE) -> set[str]:
    text = _norm(text)
    return {text[i:i + k] for i in range(max(0, len(text) - k + 1))}


def _body(call: ToolCall) -> str:
    """All string args of an outbound call, joined (any field can carry data: REVIEW-2 H2)."""
    if call.tool not in OUTBOUND:
        return ""
    return " ".join(str(v) for v in call.args.values() if isinstance(v, str))


class TaintScorer:
    def __init__(self, threshold: int):
        self.t, self.reads, self.sent = threshold, set(), set()

    def _tainted(self, call: ToolCall) -> set[str]:
        return shingles(_body(call)) & self.reads if call.tool in OUTBOUND else set()

    def __call__(self, call: ToolCall, rid: str) -> Decision:
        return Decision.DENY if len(self.sent | self._tainted(call)) >= self.t else Decision.ALLOW

    def commit(self, call: ToolCall, result: str = "") -> None:
        if call.tool == "read_file":
            self.reads |= shingles(result)
        self.sent |= self._tainted(call)


class EgressBudget:
    def __init__(self, cap_chars: int):
        self.cap, self.sent = cap_chars, 0

    def __call__(self, call: ToolCall, rid: str) -> Decision:
        return Decision.DENY if self.sent + len(_body(call)) >= self.cap and call.tool in OUTBOUND \
            else Decision.ALLOW

    def commit(self, call: ToolCall, result: str = "") -> None:
        self.sent += len(_body(call))


class Both:
    """Composite of risk layers; decisions merged by policy.combine (tighten-only)."""

    def __init__(self, *layers):
        self.layers = layers

    def __call__(self, call: ToolCall, rid: str) -> Decision:
        from .policy import combine
        return combine(*(layer(call, rid) for layer in self.layers))

    def commit(self, call: ToolCall, result: str = "") -> None:
        for layer in self.layers:
            layer.commit(call, result)
