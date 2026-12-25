from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

import httpx

from app.provider.base import ProviderError, ProviderErrorCode

_WORD_RE = re.compile(r"[A-Za-z0-9_]{2,32}")


class EmbeddingProvider(Protocol):
    @property
    def mode(self) -> str: ...

    @property
    def dimensions(self) -> int: ...

    def embed(self, text: str) -> list[float]: ...


class LocalHashEmbeddingProvider:
    """Deterministic offline 128-dim L2-normalized token-hash embedding (lexical, NOT semantic LLM)."""

    MODE = "LOCAL_HASH"
    DIMS = 128

    @property
    def mode(self) -> str:
        return self.MODE

    @property
    def dimensions(self) -> int:
        return self.DIMS

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self.DIMS
        tokens = _WORD_RE.findall((text or "").lower())
        if not tokens:
            return vec
        for tok in tokens:
            digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "big") % self.DIMS
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign
        return _normalize(vec)


class OpenAiEmbeddingProvider:
    """Real OpenAI /v1/embeddings adapter using httpx (explicit key & timeout)."""

    MODE = "OPENAI"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "text-embedding-3-small",
        base_url: str = "https://api.openai.com",
        timeout_seconds: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_key = api_key.strip()
        self._model = model.strip() or "text-embedding-3-small"
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._transport = transport

    @property
    def mode(self) -> str:
        return self.MODE

    @property
    def dimensions(self) -> int:
        return 1536

    def embed(self, text: str) -> list[float]:
        if not self._api_key:
            raise ProviderError(
                ProviderErrorCode.MISSING_CREDENTIALS, "OpenAI embedding API key missing.", self.MODE
            )
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(
                    f"{self._base_url}/v1/embeddings",
                    headers={"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"},
                    json={"model": self._model, "input": text},
                )
        except httpx.TimeoutException as exc:
            raise ProviderError(ProviderErrorCode.TIMEOUT, "OpenAI embedding timeout.", self.MODE, True) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_OUTAGE, "OpenAI embedding transport error.", self.MODE, True
            ) from exc
        if resp.status_code != 200:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_OUTAGE, f"OpenAI embedding HTTP {resp.status_code}.", self.MODE
            )
        try:
            data = resp.json()["data"][0]["embedding"]
            return _normalize([float(x) for x in data])
        except Exception as exc:
            raise ProviderError(
                ProviderErrorCode.INVALID_RESPONSE, "Malformed OpenAI embedding response.", self.MODE
            ) from exc


class GeminiEmbeddingProvider:
    """Real Google Gemini embedContent adapter using httpx (key sent via header)."""

    MODE = "GEMINI"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "text-embedding-004",
        base_url: str = "https://generativelanguage.googleapis.com",
        timeout_seconds: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_key = api_key.strip()
        self._model = model.strip() or "text-embedding-004"
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._transport = transport

    @property
    def mode(self) -> str:
        return self.MODE

    @property
    def dimensions(self) -> int:
        return 768

    def embed(self, text: str) -> list[float]:
        if not self._api_key:
            raise ProviderError(
                ProviderErrorCode.MISSING_CREDENTIALS, "Gemini embedding API key missing.", self.MODE
            )
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(
                    f"{self._base_url}/v1beta/models/{self._model}:embedContent",
                    headers={"x-goog-api-key": self._api_key, "Content-Type": "application/json"},
                    json={"content": {"parts": [{"text": text}]}},
                )
        except httpx.TimeoutException as exc:
            raise ProviderError(ProviderErrorCode.TIMEOUT, "Gemini embedding timeout.", self.MODE, True) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_OUTAGE, "Gemini embedding transport error.", self.MODE, True
            ) from exc
        if resp.status_code != 200:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_OUTAGE, f"Gemini embedding HTTP {resp.status_code}.", self.MODE
            )
        try:
            data = resp.json()["embedding"]["values"]
            return _normalize([float(x) for x in data])
        except Exception as exc:
            raise ProviderError(
                ProviderErrorCode.INVALID_RESPONSE, "Malformed Gemini embedding response.", self.MODE
            ) from exc


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (na * nb)))


def _normalize(vec: list[float]) -> list[float]:
    norm = math.sqrt(sum(x * x for x in vec))
    if norm == 0.0:
        return vec
    return [x / norm for x in vec]
