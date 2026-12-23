"""Core policy-driven encryption, decryption, and lazy-upgrade engine."""

from __future__ import annotations

import os
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from .envelope import ENVELOPE_VERSION, Envelope, hash_aad
from .exceptions import EnvelopeError, RevokedAlgorithmError
from .keyring import KeyRing
from .kms import KeyBackend, LocalKeyRingBackend
from .policy import AlgorithmStatus, CryptoPolicy
from .providers import AlgorithmRegistry


@dataclass
class EngineMetrics:
    """In-memory telemetry counters for algorithm usage and upgrades."""

    encrypt_counts: Counter[str] = field(default_factory=Counter)
    decrypt_counts: Counter[str] = field(default_factory=Counter)
    upgrade_counts: Counter[str] = field(default_factory=Counter)
    quarantine_hits: Counter[str] = field(default_factory=Counter)
    revoked_blocks: Counter[str] = field(default_factory=Counter)
    dek_cache_hits: int = 0
    dek_cache_misses: int = 0


@dataclass
class _CachedDEK:
    alg_id: str
    kid: str
    kek_alg: str
    dek: bytes
    wrapped_dek: bytes
    expires_at: float
    uses: int = 0


class CryptoEngine:
    """High-level crypto-agile engine enforcing policy on every encrypt/decrypt."""

    def __init__(
        self,
        policy: CryptoPolicy,
        keyring: KeyRing | None = None,
        registry: AlgorithmRegistry | None = None,
        backend: KeyBackend | None = None,
        dek_cache_ttl_seconds: float = 0.0,
        dek_cache_max_uses: int = 1000,
    ) -> None:
        self.policy = policy
        self.registry = registry or AlgorithmRegistry.default()
        if backend is not None:
            self.backend = backend
        elif keyring is not None:
            self.backend = LocalKeyRingBackend(keyring=keyring, registry=self.registry)
        else:
            raise ValueError("CryptoEngine requires either `keyring` or `backend`")
        self.keyring = keyring
        if dek_cache_max_uses < 1 or dek_cache_max_uses > 1_048_576:
            raise ValueError("dek_cache_max_uses must be between 1 and 1,048,576")
        self.dek_cache_ttl_seconds = dek_cache_ttl_seconds
        self.dek_cache_max_uses = dek_cache_max_uses
        self._cached_dek: _CachedDEK | None = None
        self.metrics = EngineMetrics()

    def _get_or_wrap_dek(self, alg_id: str, kid: str, key_size: int, aad: bytes) -> tuple[bytes, str, bytes]:
        # Only cache DEKs when AAD is not bound to the wrapped DEK (or when ttl > 0 and aad == b"")
        now = time.monotonic()
        if (
            self.dek_cache_ttl_seconds > 0
            and not aad
            and self._cached_dek is not None
            and self._cached_dek.alg_id == alg_id
            and self._cached_dek.kid == kid
            and self._cached_dek.expires_at > now
            and self._cached_dek.uses < self.dek_cache_max_uses
        ):
            self._cached_dek.uses += 1
            self.metrics.dek_cache_hits += 1
            return self._cached_dek.dek, self._cached_dek.kek_alg, self._cached_dek.wrapped_dek

        dek = os.urandom(key_size)
        kek_alg, wrapped_dek = self.backend.wrap_dek(kid, dek, aad=aad)
        self.metrics.dek_cache_misses += 1
        if self.dek_cache_ttl_seconds > 0 and not aad:
            self._cached_dek = _CachedDEK(
                alg_id=alg_id,
                kid=kid,
                kek_alg=kek_alg,
                dek=dek,
                wrapped_dek=wrapped_dek,
                expires_at=now + self.dek_cache_ttl_seconds,
                uses=1,
            )
        return dek, kek_alg, wrapped_dek

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> Envelope:
        """Encrypt plaintext using the policy's active algorithm and key ID."""
        alg_id = self.policy.active_alg
        kid = self.policy.active_kid

        aead = self.registry.get_aead(alg_id)
        dek, kek_alg, wrapped_dek = self._get_or_wrap_dek(alg_id, kid, aead.key_size, aad)
        nonce, ciphertext = aead.encrypt(dek, plaintext, aad=aad)

        self.metrics.encrypt_counts[alg_id] += 1
        return Envelope(
            v=ENVELOPE_VERSION,
            alg=alg_id,
            kid=kid,
            kek_alg=kek_alg,
            wrapped_dek=wrapped_dek,
            nonce=nonce,
            ciphertext=ciphertext,
            aad_hash=hash_aad(aad) if aad else "",
        )

    def decrypt(self, envelope: Envelope, aad: bytes = b"") -> bytes:
        """Decrypt an envelope if its algorithm is permitted by policy."""
        status = self.policy.status_for(envelope.alg)
        if status == AlgorithmStatus.REVOKED:
            self.metrics.revoked_blocks[envelope.alg] += 1
            raise RevokedAlgorithmError(
                f"Algorithm '{envelope.alg}' is revoked by policy and cannot be decrypted"
            )
        if status == AlgorithmStatus.QUARANTINE:
            self.metrics.quarantine_hits[envelope.alg] += 1

        aead = self.registry.get_aead(envelope.alg)
        dek = self.backend.unwrap_dek(
            envelope.kid, envelope.kek_alg, envelope.wrapped_dek, aad=aad
        )
        plaintext = aead.decrypt(dek, envelope.nonce, envelope.ciphertext, aad=aad)

        self.metrics.decrypt_counts[envelope.alg] += 1
        return plaintext

    def decrypt_and_upgrade(
        self, envelope: Envelope, aad: bytes = b""
    ) -> tuple[bytes, Envelope | None]:
        """Decrypt and transparently re-encrypt if the envelope uses a deprecated suite."""
        plaintext = self.decrypt(envelope, aad=aad)
        if self.policy.needs_upgrade(envelope.alg, envelope.kid):
            upgraded = self.encrypt(plaintext, aad=aad)
            self.metrics.upgrade_counts[envelope.alg] += 1
            return plaintext, upgraded
        return plaintext, None

    def rewrap_dek_only(self, envelope: Envelope, aad: bytes = b"") -> Envelope:
        """Rotate KEK/key_id by re-wrapping only the DEK without decrypting ciphertext."""
        status = self.policy.status_for(envelope.alg)
        if status == AlgorithmStatus.REVOKED:
            self.metrics.revoked_blocks[envelope.alg] += 1
            raise RevokedAlgorithmError(
                f"Algorithm '{envelope.alg}' is revoked by policy and cannot be re-wrapped"
            )
        dek = self.backend.unwrap_dek(
            envelope.kid, envelope.kek_alg, envelope.wrapped_dek, aad=aad
        )
        new_kek_alg, new_wrapped_dek = self.backend.wrap_dek(
            self.policy.active_kid, dek, aad=aad
        )
        self.metrics.upgrade_counts[envelope.alg] += 1
        return Envelope(
            v=envelope.v,
            alg=envelope.alg,
            kid=self.policy.active_kid,
            kek_alg=new_kek_alg,
            wrapped_dek=new_wrapped_dek,
            nonce=envelope.nonce,
            ciphertext=envelope.ciphertext,
            aad_hash=envelope.aad_hash,
        )

    def rewrap(
        self, envelope: Envelope, aad: bytes = b"", force_reencrypt: bool = False
    ) -> Envelope:
        """Upgrade any allowed envelope to the active algorithm and key ID.

        Uses the fast DEK-only re-wrap path when only `kid` changed (same AEAD),
        unless `force_reencrypt=True` (e.g. after a DEK exposure incident).
        """
        if envelope.alg == self.policy.active_alg and not force_reencrypt:
            return self.rewrap_dek_only(envelope, aad=aad)
        plaintext = self.decrypt(envelope, aad=aad)
        upgraded = self.encrypt(plaintext, aad=aad)
        self.metrics.upgrade_counts[envelope.alg] += 1
        return upgraded

    def decrypt_and_upgrade_raw(
        self,
        raw_payload: bytes | str,
        aad: bytes = b"",
        legacy_decryptor: Callable[[bytes, bytes], bytes] | None = None,
    ) -> tuple[bytes, Envelope | None]:
        """Brownfield helper: decrypt either an Envelope or a legacy raw ciphertext.

        If `raw_payload` is not a cryptovincibility Envelope and `legacy_decryptor`
        is provided, decrypts it using `legacy_decryptor(raw_bytes, aad)` and
        returns `(plaintext, newly_wrapped_envelope)`.
        """
        raw_bytes = raw_payload.encode("utf-8") if isinstance(raw_payload, str) else raw_payload
        try:
            env = (
                Envelope.from_compact_bytes(raw_bytes)
                if raw_bytes.startswith(b"CV01")
                else Envelope.from_bytes(raw_bytes)
            )
            return self.decrypt_and_upgrade(env, aad=aad)
        except EnvelopeError:
            if legacy_decryptor is None:
                raise
            plaintext = legacy_decryptor(raw_bytes, aad)
            upgraded = self.encrypt(plaintext, aad=aad)
            self.metrics.upgrade_counts["legacy-raw"] += 1
            return plaintext, upgraded
