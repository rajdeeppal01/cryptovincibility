"""Upgradable digital signatures with post-quantum ML-DSA-65 and countersigning."""

from __future__ import annotations

import base64
import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from .exceptions import EnvelopeError, KeyNotFoundError, RevokedAlgorithmError, UnknownAlgorithmError
from .policy import AlgorithmStatus, CryptoPolicy


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SignatureProvider(ABC):
    """Interface for digital signature algorithms."""

    alg_id: str

    @abstractmethod
    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return `(private_bytes, public_bytes)`."""

    @abstractmethod
    def sign(self, private_bytes: bytes, message: bytes) -> bytes:
        """Sign `message` and return signature bytes."""

    @abstractmethod
    def verify(self, public_bytes: bytes, signature: bytes, message: bytes) -> bool:
        """Return True if `signature` is valid for `message`."""


class Ed25519SignatureProvider(SignatureProvider):
    alg_id = "ed25519"

    def generate_keypair(self) -> tuple[bytes, bytes]:
        priv = ed25519.Ed25519PrivateKey.generate()
        return priv.private_bytes_raw(), priv.public_key().public_bytes_raw()

    def sign(self, private_bytes: bytes, message: bytes) -> bytes:
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(private_bytes)
        return priv.sign(message)

    def verify(self, public_bytes: bytes, signature: bytes, message: bytes) -> bool:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(public_bytes)
        try:
            pub.verify(signature, message)
            return True
        except InvalidSignature:
            return False


class MLDSA65SignatureProvider(SignatureProvider):
    alg_id = "ml-dsa-65"

    def generate_keypair(self) -> tuple[bytes, bytes]:
        priv = mldsa.MLDSA65PrivateKey.generate()
        return priv.private_bytes_raw(), priv.public_key().public_bytes_raw()

    def sign(self, private_bytes: bytes, message: bytes) -> bytes:
        priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(private_bytes)
        return priv.sign(message)

    def verify(self, public_bytes: bytes, signature: bytes, message: bytes) -> bool:
        pub = mldsa.MLDSA65PublicKey.from_public_bytes(public_bytes)
        try:
            pub.verify(signature, message)
            return True
        except InvalidSignature:
            return False


@dataclass(frozen=True, slots=True)
class SignatureEnvelope:
    """Self-describing signature container supporting timestamped countersignatures."""

    v: int
    alg: str
    kid: str
    payload_hash: str
    signature: bytes
    signed_at: str
    countersignatures: tuple[SignatureEnvelope, ...] = field(default_factory=tuple)

    def countersign_binding(self) -> bytes:
        """Canonical byte string bound by a countersignature."""
        return json.dumps(
            {
                "alg": self.alg,
                "kid": self.kid,
                "payload_hash": self.payload_hash,
                "signature": _b64e(self.signature),
                "signed_at": self.signed_at,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "alg": self.alg,
            "kid": self.kid,
            "payload_hash": self.payload_hash,
            "signature": _b64e(self.signature),
            "signed_at": self.signed_at,
            "countersignatures": [cs.to_dict() for cs in self.countersignatures],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignatureEnvelope:
        for key in ("v", "alg", "kid", "payload_hash", "signature", "signed_at"):
            if key not in data:
                raise EnvelopeError(f"Missing required signature field: {key}")
        return cls(
            v=int(data["v"]),
            alg=str(data["alg"]),
            kid=str(data["kid"]),
            payload_hash=str(data["payload_hash"]),
            signature=_b64d(str(data["signature"])),
            signed_at=str(data["signed_at"]),
            countersignatures=tuple(
                cls.from_dict(item) for item in data.get("countersignatures", [])
            ),
        )

    @classmethod
    def from_json(cls, raw: str) -> SignatureEnvelope:
        return cls.from_dict(json.loads(raw))


class SignatureKeyStore:
    """Stores signing private keys and verification public keys by kid."""

    def __init__(self) -> None:
        self._private: dict[str, bytes] = {}
        self._public: dict[str, bytes] = {}
        self._algs: dict[str, str] = {}

    def add_keypair(self, kid: str, alg: str, private_bytes: bytes, public_bytes: bytes) -> None:
        self._private[kid] = private_bytes
        self._public[kid] = public_bytes
        self._algs[kid] = alg

    def get_private(self, kid: str) -> tuple[str, bytes]:
        if kid not in self._private:
            raise KeyNotFoundError(f"Signing private key '{kid}' not found")
        return self._algs[kid], self._private[kid]

    def get_public(self, kid: str) -> tuple[str, bytes]:
        if kid not in self._public:
            raise KeyNotFoundError(f"Verification public key '{kid}' not found")
        return self._algs[kid], self._public[kid]


class UpgradableSigner:
    """Signs payloads and upgrades legacy signatures via post-quantum countersigning."""

    def __init__(self, keystore: SignatureKeyStore) -> None:
        self.keystore = keystore
        self._providers: dict[str, SignatureProvider] = {
            "ed25519": Ed25519SignatureProvider(),
            "ml-dsa-65": MLDSA65SignatureProvider(),
        }

    def generate_key(self, kid: str, alg: str) -> None:
        provider = self._get_provider(alg)
        priv, pub = provider.generate_keypair()
        self.keystore.add_keypair(kid, alg, priv, pub)

    def _get_provider(self, alg: str) -> SignatureProvider:
        if alg not in self._providers:
            raise UnknownAlgorithmError(f"Unknown signature algorithm: {alg}")
        return self._providers[alg]

    def sign(self, payload: bytes, kid: str) -> SignatureEnvelope:
        alg, priv = self.keystore.get_private(kid)
        provider = self._get_provider(alg)
        sig = provider.sign(priv, payload)
        return SignatureEnvelope(
            v=1,
            alg=alg,
            kid=kid,
            payload_hash=_sha256_hex(payload),
            signature=sig,
            signed_at=datetime.now(timezone.utc).isoformat(),
        )

    def countersign(
        self, payload: bytes, envelope: SignatureEnvelope, new_kid: str
    ) -> SignatureEnvelope:
        """Attest an existing valid signature under a newer (e.g., ML-DSA-65) key."""
        if not self.verify(payload, envelope):
            raise EnvelopeError("Cannot countersign an invalid original signature")

        new_alg, new_priv = self.keystore.get_private(new_kid)
        provider = self._get_provider(new_alg)
        binding = envelope.countersign_binding()
        cs_sig = provider.sign(new_priv, binding)

        cs_env = SignatureEnvelope(
            v=1,
            alg=new_alg,
            kid=new_kid,
            payload_hash=_sha256_hex(binding),
            signature=cs_sig,
            signed_at=datetime.now(timezone.utc).isoformat(),
        )
        return SignatureEnvelope(
            v=envelope.v,
            alg=envelope.alg,
            kid=envelope.kid,
            payload_hash=envelope.payload_hash,
            signature=envelope.signature,
            signed_at=envelope.signed_at,
            countersignatures=(*envelope.countersignatures, cs_env),
        )

    def verify(
        self,
        payload: bytes,
        envelope: SignatureEnvelope,
        policy: CryptoPolicy | None = None,
    ) -> bool:
        """Verify payload signature, honoring countersignatures when an older alg is revoked."""
        if envelope.payload_hash != _sha256_hex(payload):
            return False

        is_revoked = (
            policy is not None and policy.status_for(envelope.alg) == AlgorithmStatus.REVOKED
        )

        if not is_revoked:
            provider = self._get_provider(envelope.alg)
            _, pub = self.keystore.get_public(envelope.kid)
            return provider.verify(pub, envelope.signature, payload)

        # Original algorithm is revoked: check if a non-revoked countersignature attests it.
        binding = envelope.countersign_binding()
        for cs in envelope.countersignatures:
            if policy is not None and policy.status_for(cs.alg) == AlgorithmStatus.REVOKED:
                continue
            cs_provider = self._get_provider(cs.alg)
            _, cs_pub = self.keystore.get_public(cs.kid)
            if cs.payload_hash == _sha256_hex(binding) and cs_provider.verify(
                cs_pub, cs.signature, binding
            ):
                return True

        raise RevokedAlgorithmError(
            f"Signature algorithm '{envelope.alg}' is revoked and has no valid countersignature"
        )
