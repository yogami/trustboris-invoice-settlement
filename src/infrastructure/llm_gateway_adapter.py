"""LLM gateway client routing Boris calls via x-boris-api-key and failing closed on errors."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import httpx

from src.domain.enums import ExecutionPath, GatewayCallStatus, LlmExecutionMode
from src.domain.iban_pii import (
    count_unmasked_ibans,
    count_unmasked_pii,
    mask_ibans_only,
    mask_names_strict,
    screen_reply_strict,
)
from src.domain.models import ModelPromptRequest, ModelPromptResult
from src.infrastructure.boris_perimeter_adapter import BorisGatewayConfig, load_boris_config

OPENROUTER_CHAT_URL = "https://openrouter.ai/api/v1/chat/completions"
HTTP_TIMEOUT_SECONDS = 15.0
MAX_COMPLETION_TOKENS = 220
BORIS_PLACEHOLDER_KEY = "unused"
HTTP_STATUS_MAP = {
    401: GatewayCallStatus.SHIELD_BLOCKED_403,
    403: GatewayCallStatus.SHIELD_BLOCKED_403,
    429: GatewayCallStatus.THROTTLED_429,
}


@dataclass(frozen=True)
class _WirePrep:
    wire_prompt: str
    iban_hits: int
    name_hits: int
    use_boris_gw: bool
    upstream_leaks: int


@dataclass(frozen=True)
class _HttpTarget:
    url: str
    headers: dict[str, str]
    model_id: str


def _classify_http_status(status_code: int) -> GatewayCallStatus:
    return HTTP_STATUS_MAP.get(status_code, GatewayCallStatus.GATEWAY_ERROR)


def _format_gateway_error(invoice_id: str, exc: Exception) -> tuple[str, str, GatewayCallStatus]:
    if isinstance(exc, httpx.HTTPStatusError):
        status = _classify_http_status(exc.response.status_code)
        return f"Gateway denied {invoice_id} (HTTP {exc.response.status_code}).", status.value, status
    err = GatewayCallStatus.GATEWAY_ERROR
    return f"Gateway error for {invoice_id} ({type(exc).__name__}).", err.value, err


class LlmGatewayAdapter:
    """Implements ModelClientPort with dynamic .env reload, fail-closed status, and PII screening."""

    def __init__(
        self,
        config: BorisGatewayConfig,
        transport: httpx.AsyncBaseTransport | None = None,
        env_path: Path | None = None,
    ) -> None:
        self._config = config
        self._transport = transport
        self._env_path = env_path

    def _active_config(self) -> BorisGatewayConfig:
        if self._env_path is not None:
            return load_boris_config(self._env_path)
        return self._config

    def _prepare_boris_prompt(self, request: ModelPromptRequest, cfg: BorisGatewayConfig) -> _WirePrep:
        iban_res = mask_ibans_only(request.prompt_text)
        has_boris = bool(cfg.openai_base_url and cfg.boris_gateway_key)
        if has_boris:
            return _WirePrep(
                iban_res.sanitized_text,
                iban_res.masked_iban_count,
                0,
                True,
                count_unmasked_ibans(iban_res.sanitized_text),
            )
        name_res = mask_names_strict(iban_res.sanitized_text, request.known_names)
        leaks = count_unmasked_pii(name_res.sanitized_text, request.known_names)
        return _WirePrep(name_res.sanitized_text, iban_res.masked_iban_count, name_res.masked_name_count, False, leaks)

    def _prepare_non_boris_prompt(self, request: ModelPromptRequest) -> _WirePrep:
        if request.execution_path == ExecutionPath.UNGUARDED_DIRECT:
            leaks = count_unmasked_pii(request.prompt_text, request.known_names)
            return _WirePrep(request.prompt_text, 0, 0, False, leaks)
        iban_res = mask_ibans_only(request.prompt_text)
        leaks = count_unmasked_pii(iban_res.sanitized_text, request.known_names)
        return _WirePrep(iban_res.sanitized_text, iban_res.masked_iban_count, 0, False, leaks)

    def _prepare_wire_prompt(self, request: ModelPromptRequest, cfg: BorisGatewayConfig) -> _WirePrep:
        if request.execution_path == ExecutionPath.BORIS_PROTECTED:
            return self._prepare_boris_prompt(request, cfg)
        return self._prepare_non_boris_prompt(request)

    def _build_http_target(self, use_boris_gateway: bool, cfg: BorisGatewayConfig) -> _HttpTarget:
        if use_boris_gateway:
            base = cfg.openai_base_url.rstrip("/")
            headers = {
                "x-boris-api-key": cfg.boris_gateway_key,
                "Authorization": f"Bearer {BORIS_PLACEHOLDER_KEY}",
                "Content-Type": "application/json",
            }
            return _HttpTarget(f"{base}/chat/completions", headers, cfg.boris_model)
        headers = {
            "Authorization": f"Bearer {cfg.openrouter_key}",
            "Content-Type": "application/json",
        }
        return _HttpTarget(OPENROUTER_CHAT_URL, headers, cfg.openrouter_model)

    async def _post_completion(self, target: _HttpTarget, prompt_text: str) -> str:
        payload = {
            "model": target.model_id,
            "max_tokens": MAX_COMPLETION_TOKENS,
            "messages": [
                {"role": "system", "content": "Audit the commercial utility invoice concisely."},
                {"role": "user", "content": prompt_text},
            ],
        }
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS, transport=self._transport) as client:
            response = await client.post(target.url, headers=target.headers, json=payload)
            response.raise_for_status()
            data = response.json()
        return str(data["choices"][0]["message"]["content"])

    async def _execute_live_http(
        self,
        invoice_id: str,
        target: _HttpTarget,
        wire_prompt: str,
    ) -> tuple[str, str, GatewayCallStatus]:
        try:
            reply = await self._post_completion(target, wire_prompt)
            return reply, f"live:{target.model_id}", GatewayCallStatus.OK
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            return _format_gateway_error(invoice_id, exc)

    async def _run_live_mode(
        self,
        request: ModelPromptRequest,
        prep: _WirePrep,
        cfg: BorisGatewayConfig,
    ) -> tuple[str, str, GatewayCallStatus]:
        has_cred = bool(cfg.boris_gateway_key) if prep.use_boris_gw else bool(cfg.openrouter_key)
        if not has_cred:
            return (
                f"Gateway error (missing API credential) for {request.invoice_id}.",
                "missing-credential",
                GatewayCallStatus.GATEWAY_ERROR,
            )
        target = self._build_http_target(prep.use_boris_gw, cfg)
        return await self._execute_live_http(request.invoice_id, target, prep.wire_prompt)

    async def _run_or_offline(
        self,
        request: ModelPromptRequest,
        prep: _WirePrep,
        cfg: BorisGatewayConfig,
    ) -> tuple[str, str, GatewayCallStatus]:
        if request.llm_mode == LlmExecutionMode.DETERMINISTIC_OFFLINE:
            label = f"{request.execution_path.value.lower()}-offline"
            return f"Audit completed for {request.invoice_id}.", label, GatewayCallStatus.OFFLINE_DETERMINISTIC
        return await self._run_live_mode(request, prep, cfg)

    def _screen_output(
        self,
        reply_text: str,
        path: ExecutionPath,
        known_names: tuple[str, ...],
    ) -> tuple[str, int]:
        if path == ExecutionPath.UNGUARDED_DIRECT:
            return reply_text, 0
        screened = (
            screen_reply_strict(reply_text, known_names)
            if path == ExecutionPath.BORIS_PROTECTED
            else mask_ibans_only(reply_text)
        )
        return screened.sanitized_text, screened.masked_iban_count

    async def complete_audit_prompt(self, request: ModelPromptRequest) -> ModelPromptResult:
        """Send prompt via active path, fail closed on gateway errors, and screen replies."""
        cfg = self._active_config()
        prep = self._prepare_wire_prompt(request, cfg)
        raw_reply, provider_label, call_status = await self._run_or_offline(request, prep, cfg)
        safe_reply, out_iban_hits = self._screen_output(raw_reply, request.execution_path, request.known_names)
        return ModelPromptResult(
            summary_text=safe_reply,
            outbound_prompt_wire=prep.wire_prompt,
            provider_label=provider_label,
            call_status=call_status,
            iban_masked_count=prep.iban_hits,
            name_masked_count=prep.name_hits,
            upstream_llm_leaked_pii_count=prep.upstream_leaks,
            output_iban_leaked_count=out_iban_hits,
        )
