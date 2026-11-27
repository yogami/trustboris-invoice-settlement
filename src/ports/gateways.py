"""ISP-compliant gateway ports (<= 3 public methods per Protocol, zero Any)."""

from __future__ import annotations

from typing import Protocol

from src.domain.enums import ExecutionPath, SettlementStatus
from src.domain.models import (
    CallerIdentity,
    ModelPromptRequest,
    ModelPromptResult,
)


class GatewayPerimeterPort(Protocol):
    """Caller identity, MCP tool visibility, and rate-limit gate."""

    def authenticate(self, credential: str, path: ExecutionPath) -> CallerIdentity:
        """Resolve caller identity and verification posture for the active path."""

    def visible_tools(self, caller: CallerIdentity, path: ExecutionPath) -> tuple[str, ...]:
        """Return MCP tool names exposed in tools/list for this caller."""

    def check_tool_and_rate(
        self,
        caller: CallerIdentity,
        tool_name: str,
        path: ExecutionPath,
    ) -> SettlementStatus | None:
        """Return blocking SettlementStatus if auth, tool ACL, or throttle denies call."""


class ModelClientPort(Protocol):
    """Outbound LLM gateway boundary."""

    async def complete_audit_prompt(self, request: ModelPromptRequest) -> ModelPromptResult:
        """Send prompt via Boris gateway or direct unguarded path and capture wire text."""
