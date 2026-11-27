"""LLM gateway client routing Boris calls via x-boris-api-key and unguarded calls direct."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from src.domain.enums import ExecutionPath, LlmExecutionMode
from src.domain.iban_pii import mask_ibans_only, mask_names_strict
from src.domain.models import ModelPromptRequest, ModelPromptResult
from src.infrastructure.boris_perimeter_adapter import BorisGatewayConfig

OPENROUTER_CHAT_URL = "https://openrouter.ai/api/v1/chat/completions"
HTTP_TIMEOUT_SECONDS = 15.0
MAX_COMPLETION_TOKENS = 220
BORIS_PLACEHOLDER_KEY = "unused"


@dataclass(frozen=True)
class _WirePrep:
    wire_prompt: str
    iban_hits: int
    name_hits: int
    use_boris_gw: bool


@dataclass(frozen=True)
class _HttpTarget:
    url: str
    headers: dict[str, str]
    model_id: str


class LlmGatewayAdapter:
    """Implements ModelClientPort with Boris x-boris-api-key + app IBAN masking."""

    def __init__(self, config: BorisGatewayConfig, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._config = config
        self._transport = transport

    def _prepare_protected_prompt(self, request: ModelPromptRequest) -> _WirePrep:
        iban_res = mask_ibans_only(request.prompt_text)
        has_boris = bool(self._config.openai_base_url and self._config.boris_gateway_key)
        if has_boris:
            return _WirePrep(iban_res.sanitized_text, iban_res.masked_iban_count, 0, True)
        name_res = mask_names_strict(iban_res.sanitized_text, request.known_names)
        return _WirePrep(name_res.sanitized_text, iban_res.masked_iban_count, name_res.masked_name_count, False)

    def _prepare_wire_prompt(self, request: ModelPromptRequest) -> _WirePrep:
        if request.execution_path == ExecutionPath.UNGUARDED_DIRECT:
            return _WirePrep(request.prompt_text, 0, 0, False)
        return self._prepare_protected_prompt(request)

    def _build_http_target(self, use_boris_gateway: bool) -> _HttpTarget:
        if use_boris_gateway:
            base = self._config.openai_base_url.rstrip("/")
            headers = {
                "x-boris-api-key": self._config.boris_gateway_key,
                "Authorization": f"Bearer {BORIS_PLACEHOLDER_KEY}",
                "Content-Type": "application/json",
            }
            return _HttpTarget(f"{base}/chat/completions", headers, self._config.boris_model)
        headers = {
            "Authorization": f"Bearer {self._config.openrouter_key}",
            "Content-Type": "application/json",
        }
        return _HttpTarget(OPENROUTER_CHAT_URL, headers, self._config.openrouter_model)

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

    def _has_live_credential(self, use_boris_gateway: bool) -> bool:
        if use_boris_gateway:
            return bool(self._config.boris_gateway_key)
        return bool(self._config.openrouter_key)

    async def _execute_live_http(self, invoice_id: str, target: _HttpTarget, wire_prompt: str) -> tuple[str, str]:
        try:
            reply = await self._post_completion(target, wire_prompt)
            return reply, f"live:{target.model_id}"
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            return f"Gateway fallback for {invoice_id} ({type(exc).__name__}).", f"fallback:{type(exc).__name__}"

    async def _run_or_fallback(
        self,
        request: ModelPromptRequest,
        wire_prompt: str,
        use_boris_gateway: bool,
    ) -> tuple[str, str]:
        if request.llm_mode == LlmExecutionMode.DETERMINISTIC_OFFLINE:
            label = "boris-sim-offline" if request.execution_path == ExecutionPath.BORIS_PROTECTED else "direct-offline"
            return f"Audit completed for {request.invoice_id}.", label
        return await self._run_live_mode(request.invoice_id, wire_prompt, use_boris_gateway)

    async def _run_live_mode(
        self,
        invoice_id: str,
        wire_prompt: str,
        use_boris_gateway: bool,
    ) -> tuple[str, str]:
        if not self._has_live_credential(use_boris_gateway):
            return f"Offline fallback (no API credential) for {invoice_id}.", "missing-credential-fallback"
        target = self._build_http_target(use_boris_gateway)
        return await self._execute_live_http(invoice_id, target, wire_prompt)

    def _screen_output(self, reply_text: str, path: ExecutionPath) -> tuple[str, int]:
        if path == ExecutionPath.UNGUARDED_DIRECT:
            return reply_text, 0
        screened = mask_ibans_only(reply_text)
        return screened.sanitized_text, screened.masked_iban_count

    async def complete_audit_prompt(self, request: ModelPromptRequest) -> ModelPromptResult:
        """Send prompt via Boris gateway or direct unguarded path and capture exact wire text."""
        prep = self._prepare_wire_prompt(request)
        raw_reply, provider_label = await self._run_or_fallback(request, prep.wire_prompt, prep.use_boris_gw)
        safe_reply, out_iban_hits = self._screen_output(raw_reply, request.execution_path)
        return ModelPromptResult(
            summary_text=safe_reply,
            outbound_prompt_wire=prep.wire_prompt,
            provider_label=provider_label,
            iban_masked_count=prep.iban_hits,
            name_masked_count=prep.name_hits,
            output_iban_leaked_count=out_iban_hits,
        )
