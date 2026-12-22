"""Signed policy bundles for tamper-proof SaaS-to-SDK policy distribution."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from ..exceptions import CryptoPolicyError
from ..policy import CryptoPolicy


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


@dataclass(frozen=True, slots=True)
class SignedPolicyBundle:
    """Ed25519-signed policy payload distributed by the Control Plane."""

    tenant_id: str
    env: str
    seq: int
    issued_at: str
    policy_json: str
    signature_b64: str

    def canonical_payload(self) -> bytes:
        return json.dumps(
            {
                "tenant_id": self.tenant_id,
                "env": self.env,
                "seq": self.seq,
                "issued_at": self.issued_at,
                "policy_json": self.policy_json,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "env": self.env,
            "seq": self.seq,
            "issued_at": self.issued_at,
            "policy_json": self.policy_json,
            "signature_b64": self.signature_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedPolicyBundle:
        return cls(
            tenant_id=str(data["tenant_id"]),
            env=str(data["env"]),
            seq=int(data["seq"]),
            issued_at=str(data["issued_at"]),
            policy_json=str(data["policy_json"]),
            signature_b64=str(data["signature_b64"]),
        )

    def verify(self, public_key_bytes: bytes) -> CryptoPolicy:
        """Verify Ed25519 signature and return the parsed CryptoPolicy."""
        pub = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
        try:
            pub.verify(_b64d(self.signature_b64), self.canonical_payload())
        except InvalidSignature as exc:
            raise CryptoPolicyError("Policy bundle signature verification failed") from exc
        return CryptoPolicy.from_json(self.policy_json)


def sign_policy_bundle(
    tenant_id: str,
    env: str,
    seq: int,
    policy: CryptoPolicy,
    private_key: ed25519.Ed25519PrivateKey,
) -> SignedPolicyBundle:
    """Create and sign a SignedPolicyBundle with the Control Plane's Ed25519 key."""
    issued_at = datetime.now(timezone.utc).isoformat()
    policy_json = policy.to_json()
    unsigned = SignedPolicyBundle(
        tenant_id=tenant_id,
        env=env,
        seq=seq,
        issued_at=issued_at,
        policy_json=policy_json,
        signature_b64="",
    )
    sig = private_key.sign(unsigned.canonical_payload())
    return SignedPolicyBundle(
        tenant_id=tenant_id,
        env=env,
        seq=seq,
        issued_at=issued_at,
        policy_json=policy_json,
        signature_b64=_b64e(sig),
    )
