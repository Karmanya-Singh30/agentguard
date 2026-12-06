"""Tool identity binding (ADR-010). A call is allowed only if the observed tool matches its pin."""
from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass

from .policy import Decision


def description_hash(description: str) -> str:
    return hashlib.sha256(unicodedata.normalize("NFC", description).encode()).hexdigest()


@dataclass(frozen=True)
class ToolIdentity:
    server_id: str
    tool_name: str
    description_hash: str

    def __post_init__(self) -> None:
        for v in (self.server_id, self.tool_name, self.description_hash):
            if not v or not isinstance(v, str):
                raise ValueError("identity fields must be non-empty strings")
        if "/" in self.server_id or "/" in self.tool_name:  # keeps 'server/tool' unambiguous
            raise ValueError("'/' not allowed in server_id or tool_name")

    @classmethod
    def of(cls, server_id: str, tool_name: str, description: str) -> ToolIdentity:
        return cls(server_id, tool_name, description_hash(description))

    @property
    def qualified(self) -> str:
        """The name tokens must use: 'server_id/tool_name'."""
        return f"{self.server_id}/{self.tool_name}"


class ToolRegistry:
    """Pins identities per bare tool name. tofu=True pins first-seen; otherwise unpinned is denied."""

    def __init__(self, tofu: bool = True):
        self.tofu = tofu
        self._pins: dict[str, ToolIdentity] = {}

    def pin(self, ident: ToolIdentity) -> None:
        cur = self._pins.setdefault(ident.tool_name, ident)
        if cur != ident:
            raise ValueError(f"{ident.tool_name} already pinned to a different identity")

    def check(self, ident: ToolIdentity) -> tuple[Decision, str]:
        try:
            pinned = self._pins.get(ident.tool_name)
            if pinned is None:
                if not self.tofu:
                    return Decision.DENY, "unpinned tool"
                self._pins[ident.tool_name] = ident
                return Decision.ALLOW, "pinned on first sight"
            if pinned != ident:
                return Decision.DENY, "tool identity changed"
            return Decision.ALLOW, "ok"
        except Exception:  # noqa: BLE001 - fail closed
            return Decision.DENY, "identity check error"
