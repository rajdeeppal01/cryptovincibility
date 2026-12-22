"""Self-describing, variable-length cryptographic envelope."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from dataclasses import dataclass
from typing import Any

from .exceptions import EnvelopeError

ENVELOPE_VERSION = 1
_COMPACT_MAGIC = b"CV01"


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except Exception as exc:
        raise EnvelopeError(f"Invalid base64url field in envelope: {exc}") from exc


def hash_aad(aad: bytes) -> str:
    """Return a short SHA-256 digest of AAD for auditability (never stores raw AAD)."""
    return _b64e(hashlib.sha256(aad).digest()[:16])


@dataclass(frozen=True, slots=True)
class Envelope:
    """Versioned, algorithm-agnostic ciphertext container.

    Every encrypted payload carries its own algorithm ID, key ID, wrapped DEK,
    nonce, and ciphertext so legacy and upgraded algorithms coexist cleanly.
    """

    v: int
    alg: str
    kid: str
    kek_alg: str
    wrapped_dek: bytes
    nonce: bytes
    ciphertext: bytes
    aad_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "alg": self.alg,
            "kid": self.kid,
            "kek_alg": self.kek_alg,
            "wrapped_dek": _b64e(self.wrapped_dek),
            "nonce": _b64e(self.nonce),
            "ct": _b64e(self.ciphertext),
            "aad_hash": self.aad_hash,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    def to_bytes(self) -> bytes:
        return self.to_json().encode("utf-8")

    def to_compact_bytes(self) -> bytes:
        """Serialize to compact binary format (no JSON/base64 overhead)."""
        parts = [
            self.alg.encode("utf-8"),
            self.kid.encode("utf-8"),
            self.kek_alg.encode("utf-8"),
            self.wrapped_dek,
            self.nonce,
            self.ciphertext,
            self.aad_hash.encode("utf-8"),
        ]
        out = bytearray(_COMPACT_MAGIC)
        out.append(self.v)
        for part in parts:
            out.extend(struct.pack(">I", len(part)))
            out.extend(part)
        return bytes(out)

    @classmethod
    def from_compact_bytes(cls, raw: bytes) -> Envelope:
        if len(raw) < 5 or raw[:4] != _COMPACT_MAGIC:
            raise EnvelopeError("Invalid compact envelope magic header")
        version = raw[4]
        if version != ENVELOPE_VERSION:
            raise EnvelopeError(f"Unsupported envelope version: {version}")
        offset = 5
        fields: list[bytes] = []
        for _ in range(7):
            if offset + 4 > len(raw):
                raise EnvelopeError("Truncated compact envelope header")
            (length,) = struct.unpack(">I", raw[offset : offset + 4])
            offset += 4
            if offset + length > len(raw):
                raise EnvelopeError("Truncated compact envelope payload")
            fields.append(raw[offset : offset + length])
            offset += length
        if offset != len(raw):
            raise EnvelopeError("Trailing bytes in compact envelope")
        return cls(
            v=version,
            alg=fields[0].decode("utf-8"),
            kid=fields[1].decode("utf-8"),
            kek_alg=fields[2].decode("utf-8"),
            wrapped_dek=fields[3],
            nonce=fields[4],
            ciphertext=fields[5],
            aad_hash=fields[6].decode("utf-8"),
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Envelope:
        required = ("v", "alg", "kid", "kek_alg", "wrapped_dek", "nonce", "ct")
        for key in required:
            if key not in data:
                raise EnvelopeError(f"Missing required envelope field: {key}")

        version = data["v"]
        if version != ENVELOPE_VERSION:
            raise EnvelopeError(f"Unsupported envelope version: {version}")

        return cls(
            v=int(version),
            alg=str(data["alg"]),
            kid=str(data["kid"]),
            kek_alg=str(data["kek_alg"]),
            wrapped_dek=_b64d(str(data["wrapped_dek"])),
            nonce=_b64d(str(data["nonce"])),
            ciphertext=_b64d(str(data["ct"])),
            aad_hash=str(data.get("aad_hash", "")),
        )

    @classmethod
    def from_json(cls, raw: str) -> Envelope:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise EnvelopeError(f"Malformed JSON envelope: {exc}") from exc
        if not isinstance(data, dict):
            raise EnvelopeError("Envelope JSON must be an object")
        return cls.from_dict(data)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Envelope:
        try:
            return cls.from_json(raw.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise EnvelopeError(f"Envelope bytes are not valid UTF-8: {exc}") from exc
