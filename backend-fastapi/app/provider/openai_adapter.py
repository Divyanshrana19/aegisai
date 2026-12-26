from __future__ import annotations

import json
import threading
import time
from typing import Any

import httpx

from app.provider.base import (
    ProviderError,
    ProviderErrorCode,
    ProviderRequest,
    ProviderResponse,
    TokenUsage,
    ToolCallRequest,
)
from app.provider.gemini import _raise_for_status


class OpenAiProvider:
    """Official OpenAI Chat Completions REST adapter (Authorization: Bearer header)."""

    MODE = "OPENAI"

    def __init__(
        self,
        *,
        enabled: bool,
        api_key: str,
        model: str = "gpt-4o-mini",
        base_url: str = "https://api.openai.com",
        timeout_seconds: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._enabled = enabled
        self._api_key = api_key.strip()
        self._default_model = model.strip() or "gpt-4o-mini"
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._transport = transport
        self._lock = threading.Lock()
        self._invocations = 0

    @property
    def mode(self) -> str:
        return self.MODE

    @property
    def is_mock(self) -> bool:
        return False

    @property
    def default_model(self) -> str:
        return self._default_model

    @property
    def invocation_count(self) -> int:
        with self._lock:
            return self._invocations

    def is_configured(self) -> bool:
        return self._enabled and bool(self._api_key)

    def build_payload(self, request: ProviderRequest, model: str) -> dict[str, Any]:
        messages: list[dict[str, Any]] = []
        if request.system_instruction:
            messages.append({"role": "system", "content": request.system_instruction})
        if request.messages:
            for msg in request.messages:
                if msg.role in ("system", "user", "assistant"):
                    messages.append({"role": msg.role, "content": msg.content})
        else:
            messages.append({"role": "user", "content": request.sanitized_prompt})

        for rnd in request.tool_history:
            messages.append(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": json.dumps(tc.arguments, separators=(",", ":")),
                            },
                        }
                        for tc in rnd.tool_calls
                    ],
                }
            )
            for res in rnd.results:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": res.tool_call_id,
                        "name": res.name,
                        "content": res.content_json,
                    }
                )

        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        if request.structured_json:
            payload["response_format"] = {"type": "json_object"}
        if request.tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters_schema,
                    },
                }
                for t in request.tools
            ]
        return payload

    def generate(self, request: ProviderRequest) -> ProviderResponse:
        if not self._enabled:
            raise ProviderError(ProviderErrorCode.PROVIDER_DISABLED, "OpenAI provider is disabled.", self.MODE)
        if not self._api_key:
            raise ProviderError(ProviderErrorCode.MISSING_CREDENTIALS, "OpenAI API key is not configured.", self.MODE)

        model = (request.model or self._default_model).strip()
        if not model or " " in model or ".." in model:
            raise ProviderError(ProviderErrorCode.UNSUPPORTED_MODEL, "Invalid OpenAI model identifier.", self.MODE)

        url = f"{self._base_url}/v1/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }
        payload = self.build_payload(request, model)

        start_ns = time.perf_counter_ns()
        with self._lock:
            self._invocations += 1

        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            raise ProviderError(
                ProviderErrorCode.TIMEOUT, "OpenAI request timed out.", self.MODE, retryable=True
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_OUTAGE, "OpenAI transport failure.", self.MODE, retryable=True
            ) from exc

        _raise_for_status(resp, self.MODE)

        try:
            data = resp.json()
        except ValueError as exc:
            raise ProviderError(
                ProviderErrorCode.INVALID_RESPONSE, "OpenAI returned non-JSON payload.", self.MODE
            ) from exc

        if not isinstance(data, dict):
            raise ProviderError(ProviderErrorCode.INVALID_RESPONSE, "Unexpected OpenAI response format.", self.MODE)

        choices = data.get("choices")
        if not choices or not isinstance(choices, list):
            raise ProviderError(ProviderErrorCode.INVALID_RESPONSE, "OpenAI returned no choices.", self.MODE)

        raw_first = choices[0]
        first: dict[str, Any] = raw_first if isinstance(raw_first, dict) else {}
        raw_message = first.get("message")
        message: dict[str, Any] = raw_message if isinstance(raw_message, dict) else {}
        content = message.get("content")
        text = content if isinstance(content, str) else ""

        tool_calls: list[ToolCallRequest] = []
        raw_tcs = message.get("tool_calls")
        if isinstance(raw_tcs, list):
            for idx, tc in enumerate(raw_tcs):
                if not isinstance(tc, dict):
                    continue
                raw_fn = tc.get("function")
                fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
                name = fn.get("name")
                raw_args = fn.get("arguments", "{}")
                if not isinstance(name, str):
                    continue
                try:
                    parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                except (ValueError, TypeError):
                    parsed_args = {"_malformed": True}
                if not isinstance(parsed_args, dict):
                    parsed_args = {"_malformed": True}
                tool_calls.append(
                    ToolCallRequest(id=str(tc.get("id") or f"oai-tc-{idx}"), name=name, arguments=parsed_args)
                )

        raw_usage = data.get("usage")
        usage_raw: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        usage = TokenUsage(
            prompt_tokens=int(usage_raw.get("prompt_tokens", 0) or 0),
            completion_tokens=int(usage_raw.get("completion_tokens", 0) or 0),
            total_tokens=int(usage_raw.get("total_tokens", 0) or 0),
        )
        finish = str(first.get("finish_reason", "stop"))
        latency_ms = max(1, (time.perf_counter_ns() - start_ns) // 1_000_000)

        if not text and tool_calls:
            text = json.dumps({"toolCalls": [tc.name for tc in tool_calls]})

        return ProviderResponse(
            content=text,
            provider_mode=self.MODE,
            latency_ms=latency_ms,
            external_context_used=False,
            model=str(data.get("model") or model),
            is_mock=False,
            usage=usage,
            tool_calls=tuple(tool_calls),
            finish_reason=finish,
        )
