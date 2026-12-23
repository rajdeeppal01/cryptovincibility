"""Rotatable HMAC blind indexes for exact-match queries on encrypted columns."""

from __future__ import annotations

import hashlib
import hmac
import os


class BlindIndex:
    """Computes rotatable, keyed HMAC-SHA256 blind-index tokens.

    Allows SQL `WHERE email_idx = ?` queries on randomized AEAD-encrypted columns
    while supporting zero-downtime key rotation via dual-token lookups.
    """

    def __init__(self, active_kid: str, keys: dict[str, bytes] | None = None) -> None:
        self.active_kid = active_kid
        self._keys: dict[str, bytes] = dict(keys or {})
        if self.active_kid not in self._keys:
            self._keys[self.active_kid] = os.urandom(32)

    def add_key(self, kid: str, key_bytes: bytes | None = None, promote: bool = False) -> None:
        self._keys[kid] = key_bytes or os.urandom(32)
        if promote:
            self.active_kid = kid

    @staticmethod
    def _normalize(value: str, case_insensitive: bool = True) -> bytes:
        cleaned = value.strip()
        if case_insensitive:
            cleaned = cleaned.lower()
        return cleaned.encode("utf-8")

    def compute(
        self, value: str, kid: str | None = None, case_insensitive: bool = True, length_bytes: int = 16
    ) -> str:
        """Compute the tagged blind-index token (`bidx:<kid>:<hex>`) for storage."""
        target_kid = kid or self.active_kid
        key = self._keys[target_kid]
        digest = hmac.new(key, self._normalize(value, case_insensitive), hashlib.sha256).digest()
        return f"bidx:{target_kid}:{digest[:length_bytes].hex()}"

    def lookup_tokens(
        self, value: str, case_insensitive: bool = True, length_bytes: int = 16
    ) -> list[str]:
        """Return tokens across all active and legacy keys for `WHERE idx IN (...)` queries."""
        return [
            self.compute(value, kid=kid, case_insensitive=case_insensitive, length_bytes=length_bytes)
            for kid in self._keys
        ]

    def compute_dual(
        self, value: str, case_insensitive: bool = True, length_bytes: int = 16
    ) -> dict[str, str]:
        """Return `{kid: token}` across all keys for dual-writing during index rotation."""
        return {
            kid: self.compute(
                value, kid=kid, case_insensitive=case_insensitive, length_bytes=length_bytes
            )
            for kid in self._keys
        }
