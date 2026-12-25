from __future__ import annotations

import base64
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.enums import EntityCategory

logger = logging.getLogger("aegisai.vault")

PLACEHOLDER_PATTERN = re.compile(r"<([A-Z_]+)_TOKEN_([A-Za-z0-9_-]{16,64})>")
_NONCE_BYTES = 12  # 96-bit GCM nonce
_TOKEN_RANDOM_BYTES = 16  # 128-bit CSPRNG entropy


@dataclass(frozen=True)
class TokenEntryMeta:
    placeholder: str
    token_id: str
    display_ordinal: str
    category: EntityCategory
    expires_at_epoch: float


@dataclass(frozen=True)
class RestoreResult:
    restored: bool
    placeholder: str
    value: str | None = field(repr=False)
    status: str
    category: EntityCategory | None

    def __str__(self) -> str:
        return f"RestoreResult(restored={self.restored}, status={self.status}, category={self.category})"


@dataclass
class _VaultEntry:
    request_id: str
    user_id: int
    token_id: str
    display_ordinal: str
    category: EntityCategory
    nonce: bytes
    ciphertext: bytearray
    expires_at_epoch: float


class TokenVault:
    """In-memory AES-256-GCM request-scoped token vault (never persisted to DB or logs)."""

    def __init__(
        self,
        key_bytes: bytes,
        key_source: str = "EXPLICIT",
        ttl_seconds: int = 300,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if len(key_bytes) != 32:
            raise ValueError("AES-256-GCM vault key must be exactly 32 bytes (256 bits).")
        if ttl_seconds <= 0:
            raise ValueError("Vault TTL must be positive.")
        self._aesgcm = AESGCM(bytes(key_bytes))
        self.key_source = key_source
        self.ttl_seconds = ttl_seconds
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._entries_by_token: dict[str, _VaultEntry] = {}
        self._tokens_by_request: dict[str, list[str]] = {}
        logger.info("Initialized in-memory AES-256-GCM TokenVault [keySource=%s, ttlSeconds=%s]", key_source, ttl_seconds)

    def active_entry_count(self) -> int:
        with self._lock:
            self._cleanup_expired_locked()
            return len(self._entries_by_token)

    def store(
        self,
        request_id: str,
        user_id: int,
        category: EntityCategory,
        plaintext: str,
        display_ordinal: str,
    ) -> TokenEntryMeta:
        with self._lock:
            self._cleanup_expired_locked()
            token_id = ""
            for _ in range(5):
                candidate = base64.urlsafe_b64encode(os.urandom(_TOKEN_RANDOM_BYTES)).decode("ascii").rstrip("=")
                if candidate not in self._entries_by_token:
                    token_id = candidate
                    break
            if not token_id:
                raise RuntimeError("Unable to allocate unique token ID.")
            nonce = os.urandom(_NONCE_BYTES)
            aad = _build_aad(request_id, user_id, token_id)
            ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
            expires_at = self._clock() + self.ttl_seconds
            entry = _VaultEntry(
                request_id=request_id,
                user_id=user_id,
                token_id=token_id,
                display_ordinal=display_ordinal,
                category=category,
                nonce=nonce,
                ciphertext=bytearray(ciphertext),
                expires_at_epoch=expires_at,
            )
            self._entries_by_token[token_id] = entry
            self._tokens_by_request.setdefault(request_id, []).append(token_id)

        placeholder = f"<{category.value}_TOKEN_{token_id}>"
        return TokenEntryMeta(placeholder, token_id, display_ordinal, category, expires_at)

    def restore(self, placeholder: str, request_id: str, user_id: int) -> RestoreResult:
        with self._lock:
            self._cleanup_expired_locked()
            m = PLACEHOLDER_PATTERN.fullmatch(placeholder)
            if m is None:
                return RestoreResult(False, placeholder, None, "INVALID_PLACEHOLDER_FORMAT", None)
            claimed_category = m.group(1)
            token_id = m.group(2)
            entry = self._entries_by_token.get(token_id)
            if entry is None:
                return RestoreResult(False, placeholder, None, "UNKNOWN_OR_EXPIRED_TOKEN", None)
            if self._clock() > entry.expires_at_epoch:
                self._entries_by_token.pop(token_id, None)
                return RestoreResult(False, placeholder, None, "EXPIRED_TOKEN", entry.category)
            if entry.request_id != request_id:
                return RestoreResult(False, placeholder, None, "CROSS_REQUEST_REJECTED", entry.category)
            if entry.user_id != user_id:
                return RestoreResult(False, placeholder, None, "CROSS_USER_REJECTED", entry.category)
            if entry.category.value != claimed_category:
                return RestoreResult(False, placeholder, None, "CATEGORY_MISMATCH", entry.category)
            try:
                aad = _build_aad(request_id, user_id, token_id)
                plain_bytes = self._aesgcm.decrypt(entry.nonce, bytes(entry.ciphertext), aad)
                return RestoreResult(True, placeholder, plain_bytes.decode("utf-8"), "RESTORED", entry.category)
            except (InvalidTag, Exception):
                return RestoreResult(False, placeholder, None, "INTEGRITY_CHECK_FAILED", entry.category)

    def get_request_originals_for_egress(self, request_id: str, user_id: int) -> list[str]:
        """In-memory verification only; never logged, persisted, or returned over HTTP."""
        with self._lock:
            self._cleanup_expired_locked()
            ids = list(self._tokens_by_request.get(request_id, ()))
            originals: list[str] = []
            for token_id in ids:
                entry = self._entries_by_token.get(token_id)
                if entry is None or entry.user_id != user_id or self._clock() > entry.expires_at_epoch:
                    continue
                try:
                    aad = _build_aad(request_id, user_id, token_id)
                    plain_bytes = self._aesgcm.decrypt(entry.nonce, bytes(entry.ciphertext), aad)
                    originals.append(plain_bytes.decode("utf-8"))
                except (InvalidTag, Exception) as exc:
                    raise RuntimeError("Vault integrity failure during egress verification") from exc
            return originals

    def purge_request(self, request_id: str) -> None:
        with self._lock:
            ids = self._tokens_by_request.pop(request_id, None)
            if ids:
                for token_id in ids:
                    self._entries_by_token.pop(token_id, None)

    def cleanup_expired(self) -> int:
        with self._lock:
            return self._cleanup_expired_locked()

    def _cleanup_expired_locked(self) -> int:
        now = self._clock()
        expired_ids = [tid for tid, e in self._entries_by_token.items() if now > e.expires_at_epoch]
        for tid in expired_ids:
            self._entries_by_token.pop(tid, None)
        empty_reqs: list[str] = []
        for req_id, ids in self._tokens_by_request.items():
            kept = [tid for tid in ids if tid in self._entries_by_token]
            if kept:
                self._tokens_by_request[req_id] = kept
            else:
                empty_reqs.append(req_id)
        for req_id in empty_reqs:
            self._tokens_by_request.pop(req_id, None)
        return len(expired_ids)

    # Test-only inspection helpers (never called in request paths)
    def _tamper_ciphertext_for_test(self, token_id: str) -> None:
        with self._lock:
            entry = self._entries_by_token.get(token_id)
            if entry and entry.ciphertext:
                entry.ciphertext[0] ^= 0xFF

    def _get_nonce_for_test(self, token_id: str) -> bytes | None:
        with self._lock:
            entry = self._entries_by_token.get(token_id)
            return bytes(entry.nonce) if entry else None


def _build_aad(request_id: str, user_id: int, token_id: str) -> bytes:
    return f"{request_id}|{user_id}|{token_id}".encode()
