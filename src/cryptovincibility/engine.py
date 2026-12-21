"""Core policy-driven encryption, decryption, and lazy-upgrade engine."""

from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass, field

from .envelope import ENVELOPE_VERSION, Envelope, hash_aad
from .exceptions import RevokedAlgorithmError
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
    revoked_blocks: Counter[str] = field(default_factory=Counter)


class CryptoEngine:
    """High-level crypto-agile engine enforcing policy on every encrypt/decrypt."""

    def __init__(
        self,
        policy: CryptoPolicy,
        keyring: KeyRing | None = None,
        registry: AlgorithmRegistry | None = None,
        backend: KeyBackend | None = None,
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
        self.metrics = EngineMetrics()

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> Envelope:
        """Encrypt plaintext using the policy's active algorithm and key ID."""
        alg_id = self.policy.active_alg
        kid = self.policy.active_kid

        aead = self.registry.get_aead(alg_id)
        dek = os.urandom(aead.key_size)
        nonce, ciphertext = aead.encrypt(dek, plaintext, aad=aad)
        kek_alg, wrapped_dek = self.backend.wrap_dek(kid, dek, aad=aad)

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

    def rewrap(self, envelope: Envelope, aad: bytes = b"") -> Envelope:
        """Explicitly upgrade any allowed envelope to the active algorithm and key ID."""
        plaintext = self.decrypt(envelope, aad=aad)
        upgraded = self.encrypt(plaintext, aad=aad)
        self.metrics.upgrade_counts[envelope.alg] += 1
        return upgraded
