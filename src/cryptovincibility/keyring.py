"""KeyRing management for Key Encryption Keys (KEKs) by key ID."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from .exceptions import KeyNotFoundError


@dataclass(frozen=True, slots=True)
class KeyRecord:
    """Metadata and secret material for a Key Encryption Key (KEK)."""

    kid: str
    kek_alg: str
    key_bytes: bytes

    def to_dict(self) -> dict[str, str]:
        return {
            "kid": self.kid,
            "kek_alg": self.kek_alg,
            "key_b64": base64.urlsafe_b64encode(self.key_bytes).decode("ascii"),
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> KeyRecord:
        return cls(
            kid=data["kid"],
            kek_alg=data["kek_alg"],
            key_bytes=base64.urlsafe_b64decode(data["key_b64"].encode("ascii")),
        )


class KeyRing:
    """Stores active and legacy KEKs so old envelopes remain decryptable during rotation."""

    def __init__(self) -> None:
        self._keys: dict[str, KeyRecord] = {}

    def add_key(self, kid: str, kek_alg: str, key_bytes: bytes) -> KeyRecord:
        record = KeyRecord(kid=kid, kek_alg=kek_alg, key_bytes=key_bytes)
        self._keys[kid] = record
        return record

    def generate_key(self, kid: str, kek_alg: str = "kw-aes256-gcm") -> KeyRecord:
        if kek_alg == "kw-aes256-gcm":
            key_bytes = os.urandom(32)
        elif kek_alg == "kw-x25519-hkdf":
            priv = x25519.X25519PrivateKey.generate()
            key_bytes = priv.private_bytes_raw()
        elif kek_alg == "kw-x25519-mlkem768":
            x_priv = x25519.X25519PrivateKey.generate()
            m_priv = mlkem.MLKEM768PrivateKey.generate()
            key_bytes = x_priv.private_bytes_raw() + m_priv.private_bytes_raw()
        else:
            key_bytes = os.urandom(32)
        return self.add_key(kid=kid, kek_alg=kek_alg, key_bytes=key_bytes)

    def get(self, kid: str) -> KeyRecord:
        if kid not in self._keys:
            raise KeyNotFoundError(f"Key ID '{kid}' not found in keyring")
        return self._keys[kid]

    def remove(self, kid: str) -> None:
        self._keys.pop(kid, None)

    @property
    def key_ids(self) -> list[str]:
        return sorted(self._keys.keys())

    def to_json(self) -> str:
        return json.dumps([rec.to_dict() for rec in self._keys.values()], indent=2)

    @classmethod
    def from_json(cls, raw: str) -> KeyRing:
        ring = cls()
        for item in json.loads(raw):
            rec = KeyRecord.from_dict(item)
            ring._keys[rec.kid] = rec
        return ring
