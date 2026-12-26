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


class GeminiProvider:
    """Official Google Gemini generateContent REST adapter (key sent via x-goog-api-key header)."""

    MODE = "GEMINI"

    def __init__(
        self,
        *,
        enabled: bool,
        api_key: str,
        model: str = "gemini-2.0-flash",
        base_url: str = "https://generativelanguage.googleapis.com",
        timeout_seconds: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._enabled = enabled
        self._api_key = api_key.strip()
        self._default_model = model.strip() or "gemini-2.0-flash"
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

    def build_payload(self, request: ProviderRequest) -> dict[str, Any]:
        contents: list[dict[str, Any]] = []
        if request.messages:
            for msg in request.messages:
                if msg.role == "system":
                    continue
                role = "model" if msg.role == "assistant" else "user"
                contents.append({"role": role, "parts": [{"text": msg.content}]})
        else:
            contents.append({"role": "user", "parts": [{"text": request.sanitized_prompt}]})

        for rnd in request.tool_history:
            contents.append(
                {
                    "role": "model",
                    "parts": [
                        {"functionCall": {"name": tc.name, "args": tc.arguments}}
                        for tc in rnd.tool_calls
                    ],
                }
            )
            fr_parts: list[dict[str, Any]] = []
            for res in rnd.results:
                try:
                    parsed = json.loads(res.content_json)
                    response_obj = parsed if isinstance(parsed, dict) else {"result": parsed}
                except ValueError:
                    response_obj = {"error": "INVALID_TOOL_JSON"}
                fr_parts.append(
                    {"functionResponse": {"name": res.name, "response": response_obj}}
                )
            contents.append({"role": "user", "parts": fr_parts})

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "temperature": request.temperature,
                "maxOutputTokens": request.max_tokens,
            },
        }
        if request.structured_json:
            payload["generationConfig"]["responseMimeType"] = "application/json"
        if request.system_instruction:
            payload["systemInstruction"] = {"parts": [{"text": request.system_instruction}]}
        if request.tools:
            payload["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters_schema,
                        }
                        for t in request.tools
                    ]
                }
            ]
        return payload

    def generate(self, request: ProviderRequest) -> ProviderResponse:
        if not self._enabled:
            raise ProviderError(ProviderErrorCode.PROVIDER_DISABLED, "Gemini provider is disabled.", self.MODE)
        if not self._api_key:
            raise ProviderError(ProviderErrorCode.MISSING_CREDENTIALS, "Gemini API key is not configured.", self.MODE)

        model = (request.model or self._default_model).strip()
        if not model or "/" in model or ".." in model:
            raise ProviderError(ProviderErrorCode.UNSUPPORTED_MODEL, "Invalid Gemini model identifier.", self.MODE)

        url = f"{self._base_url}/v1beta/models/{model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self._api_key,
        }
        payload = self.build_payload(request)

        start_ns = time.perf_counter_ns()
        with self._lock:
            self._invocations += 1

        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            raise ProviderError(
                ProviderErrorCode.TIMEOUT, "Gemini request timed out.", self.MODE, retryable=True
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_OUTAGE, "Gemini transport failure.", self.MODE, retryable=True
            ) from exc

        _raise_for_status(resp, self.MODE)

        try:
            data = resp.json()
        except ValueError as exc:
            raise ProviderError(
                ProviderErrorCode.INVALID_RESPONSE, "Gemini returned non-JSON payload.", self.MODE
            ) from exc

        if not isinstance(data, dict):
            raise ProviderError(ProviderErrorCode.INVALID_RESPONSE, "Unexpected Gemini response format.", self.MODE)

        candidates = data.get("candidates")
        if not candidates or not isinstance(candidates, list):
            prompt_fb = data.get("promptFeedback")
            if isinstance(prompt_fb, dict) and prompt_fb.get("blockReason"):
                raise ProviderError(
                    ProviderErrorCode.SAFETY_BLOCKED, "Gemini blocked the request by provider safety rules.", self.MODE
                )
            raise ProviderError(ProviderErrorCode.INVALID_RESPONSE, "Gemini returned no candidates.", self.MODE)

        raw_first = candidates[0]
        first: dict[str, Any] = raw_first if isinstance(raw_first, dict) else {}
        raw_content = first.get("content")
        content_obj: dict[str, Any] = raw_content if isinstance(raw_content, dict) else {}
        raw_parts = content_obj.get("parts")
        parts: list[Any] = raw_parts if isinstance(raw_parts, list) else []

        text_chunks: list[str] = []
        tool_calls: list[ToolCallRequest] = []
        for idx, part in enumerate(parts):
            if not isinstance(part, dict):
                continue
            if isinstance(part.get("text"), str):
                text_chunks.append(part["text"])
            fc = part.get("functionCall")
            if isinstance(fc, dict) and isinstance(fc.get("name"), str):
                raw_args = fc.get("args")
                args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}
                tool_calls.append(ToolCallRequest(id=f"gem-tc-{idx}", name=fc["name"], arguments=args))

        raw_usage = data.get("usageMetadata")
        usage_raw: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        usage = TokenUsage(
            prompt_tokens=int(usage_raw.get("promptTokenCount", 0) or 0),
            completion_tokens=int(usage_raw.get("candidatesTokenCount", 0) or 0),
            total_tokens=int(usage_raw.get("totalTokenCount", 0) or 0),
        )
        finish = str(first.get("finishReason", "STOP"))
        latency_ms = max(1, (time.perf_counter_ns() - start_ns) // 1_000_000)

        joined = "\n".join(text_chunks).strip()
        if not joined and tool_calls:
            joined = json.dumps({"toolCalls": [tc.name for tc in tool_calls]})
        return ProviderResponse(
            content=joined,
            provider_mode=self.MODE,
            latency_ms=latency_ms,
            external_context_used=False,
            model=model,
            is_mock=False,
            usage=usage,
            tool_calls=tuple(tool_calls),
            finish_reason=finish,
        )


def _raise_for_status(resp: httpx.Response, mode: str) -> None:
    sc = resp.status_code
    if 200 <= sc < 300:
        return
    if sc in (401, 403):
        raise ProviderError(ProviderErrorCode.INVALID_CREDENTIALS, f"{mode} rejected credentials (HTTP {sc}).", mode)
    if sc == 404:
        raise ProviderError(ProviderErrorCode.UNSUPPORTED_MODEL, f"{mode} model not found (HTTP 404).", mode)
    if sc == 429:
        raise ProviderError(ProviderErrorCode.RATE_LIMITED, f"{mode} rate limit exceeded.", mode, retryable=True)
    if sc == 400:
        raise ProviderError(ProviderErrorCode.BAD_REQUEST, f"{mode} rejected request (HTTP 400).", mode)
    if sc >= 500:
        raise ProviderError(
            ProviderErrorCode.PROVIDER_OUTAGE, f"{mode} server error (HTTP {sc}).", mode, retryable=True
        )
    raise ProviderError(ProviderErrorCode.INVALID_RESPONSE, f"{mode} unexpected status HTTP {sc}.", mode)
