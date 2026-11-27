"""ISP-compliant gateway ports (<= 3 public methods per Protocol, zero Any)."""

from __future__ import annotations

from typing import Protocol

from src.domain.enums import ExecutionPath
from src.domain.models import (
    CallerIdentity,
    ModelPromptRequest,
    ModelPromptResult,
    PerimeterDecision,
)


class GatewayPerimeterPort(Protocol):
    """Caller identity, MCP tool visibility, and CQS-clean authorization gate."""

    def authenticate(self, credential: str, path: ExecutionPath) -> CallerIdentity:
        """Resolve caller identity and verification posture for the active path."""

    def visible_tools(self, caller: CallerIdentity, path: ExecutionPath) -> tuple[str, ...]:
        """Return MCP tool names exposed in tools/list for this caller."""

    def authorize_and_record(
        self,
        caller: CallerIdentity,
        tool_name: str,
        path: ExecutionPath,
    ) -> PerimeterDecision:
        """Authorize caller + tool + rate budget and record allowed invocation."""


class ModelClientPort(Protocol):
    """Outbound LLM gateway boundary."""

    async def complete_audit_prompt(self, request: ModelPromptRequest) -> ModelPromptResult:
        """Send prompt via Boris gateway, DIY kernel, or direct path and capture wire text."""
