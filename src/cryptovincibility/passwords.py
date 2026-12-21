"""Upgradable password hashing with lazy re-hash + AEAD envelope peppering."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os

from .engine import CryptoEngine
from .envelope import Envelope


class UpgradablePasswordHasher:
    """Solves the password-hash migration caveat in two layers:

    1. Inner hash: verifies legacy (pbkdf2_sha256) or modern (scrypt) hashes and
       lazily re-hashes on successful login when the target scheme changes.
    2. Outer pepper: wraps the hash inside a CryptoEngine Envelope so even dormant
       accounts get upgraded during batch AEAD/key rotations.
    """

    def __init__(self, engine: CryptoEngine, preferred_scheme: str = "scrypt") -> None:
        self.engine = engine
        self.preferred_scheme = preferred_scheme

    def _hash_raw(self, password: str, scheme: str) -> str:
        salt = os.urandom(16)
        if scheme == "scrypt":
            digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
            payload = {
                "scheme": "scrypt",
                "n": 16384,
                "r": 8,
                "p": 1,
                "salt": base64.b64encode(salt).decode("ascii"),
                "hash": base64.b64encode(digest).decode("ascii"),
            }
        elif scheme == "pbkdf2_sha256":
            digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
            payload = {
                "scheme": "pbkdf2_sha256",
                "iterations": 200_000,
                "salt": base64.b64encode(salt).decode("ascii"),
                "hash": base64.b64encode(digest).decode("ascii"),
            }
        else:
            raise ValueError(f"Unsupported password hash scheme: {scheme}")
        return json.dumps(payload, separators=(",", ":"))

    def _verify_raw(self, password: str, raw_hash_json: str) -> tuple[bool, str]:
        data = json.loads(raw_hash_json)
        scheme = data["scheme"]
        salt = base64.b64decode(data["salt"])
        expected = base64.b64decode(data["hash"])

        if scheme == "scrypt":
            actual = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=int(data["n"]),
                r=int(data["r"]),
                p=int(data["p"]),
            )
        elif scheme == "pbkdf2_sha256":
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, int(data["iterations"])
            )
        else:
            raise ValueError(f"Unsupported password hash scheme: {scheme}")

        return hmac.compare_digest(actual, expected), scheme

    def hash_password(self, password: str, user_id: str) -> Envelope:
        raw_hash = self._hash_raw(password, self.preferred_scheme)
        return self.engine.encrypt(raw_hash.encode("utf-8"), aad=user_id.encode("utf-8"))

    def verify_and_upgrade(
        self, password: str, user_id: str, stored: Envelope
    ) -> tuple[bool, Envelope | None]:
        """Verify password; return (True, upgraded_envelope) if scheme or AEAD needs upgrade."""
        aad = user_id.encode("utf-8")
        plaintext, upgraded_env = self.engine.decrypt_and_upgrade(stored, aad=aad)
        ok, scheme = self._verify_raw(password, plaintext.decode("utf-8"))
        if not ok:
            return False, None

        if scheme != self.preferred_scheme:
            return True, self.hash_password(password, user_id)
        return True, upgraded_env
