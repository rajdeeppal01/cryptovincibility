"""Pluggable AEAD and Key-Wrapping providers."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .exceptions import UnknownAlgorithmError


class AEADProvider(ABC):
    """Interface for symmetric Authenticated Encryption with Associated Data."""

    alg_id: str
    key_size: int
    nonce_size: int

    @abstractmethod
    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
        """Return (nonce, ciphertext)."""

    @abstractmethod
    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
        """Verify tag and return plaintext."""


class AESGCMProvider(AEADProvider):
    """AES-GCM provider supporting 128-bit or 256-bit keys."""

    def __init__(self, alg_id: str, key_size: int) -> None:
        self.alg_id = alg_id
        self.key_size = key_size
        self.nonce_size = 12

    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
        nonce = os.urandom(self.nonce_size)
        ct = AESGCM(key).encrypt(nonce, plaintext, aad or None)
        return nonce, ct

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
        return AESGCM(key).decrypt(nonce, ciphertext, aad or None)


class ChaCha20Poly1305Provider(AEADProvider):
    """ChaCha20-Poly1305 provider (256-bit key, 96-bit nonce)."""

    alg_id = "chacha20-poly1305"
    key_size = 32
    nonce_size = 12

    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
        nonce = os.urandom(self.nonce_size)
        ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad or None)
        return nonce, ct

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad or None)


class KeyWrapProvider(ABC):
    """Interface for wrapping and unwrapping Data Encryption Keys (DEKs)."""

    kek_alg_id: str

    @abstractmethod
    def wrap_dek(self, kek: bytes, dek: bytes, aad: bytes = b"") -> bytes:
        """Encrypt/encapsulate a DEK under a Key Encryption Key (KEK)."""

    @abstractmethod
    def unwrap_dek(self, kek: bytes, wrapped_dek: bytes, aad: bytes = b"") -> bytes:
        """Recover a DEK from wrapped_dek using the KEK."""


class AESGCMKeyWrapProvider(KeyWrapProvider):
    """Wraps a DEK using AES-256-GCM with a 32-byte symmetric KEK."""

    kek_alg_id = "kw-aes256-gcm"

    def wrap_dek(self, kek: bytes, dek: bytes, aad: bytes = b"") -> bytes:
        nonce = os.urandom(12)
        ct = AESGCM(kek).encrypt(nonce, dek, aad or None)
        return nonce + ct

    def unwrap_dek(self, kek: bytes, wrapped_dek: bytes, aad: bytes = b"") -> bytes:
        nonce, ct = wrapped_dek[:12], wrapped_dek[12:]
        return AESGCM(kek).decrypt(nonce, ct, aad or None)


class X25519KeyWrapProvider(KeyWrapProvider):
    """Ephemeral-static X25519 + HKDF-SHA256 + AES-256-GCM DEK wrapper.

    Demonstrates asymmetric/KEM-style variable-length DEK wrapping where the
    kek_bytes stored in the KeyRing is the 32-byte X25519 private scalar.
    """

    kek_alg_id = "kw-x25519-hkdf"

    def wrap_dek(self, kek: bytes, dek: bytes, aad: bytes = b"") -> bytes:
        recipient_priv = x25519.X25519PrivateKey.from_private_bytes(kek)
        recipient_pub = recipient_priv.public_key()

        ephemeral_priv = x25519.X25519PrivateKey.generate()
        ephemeral_pub_bytes = ephemeral_priv.public_key().public_bytes_raw()
        shared = ephemeral_priv.exchange(recipient_pub)

        wrapping_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=ephemeral_pub_bytes,
            info=b"cryptovincibility-kw-x25519",
        ).derive(shared)

        nonce = os.urandom(12)
        ct = AESGCM(wrapping_key).encrypt(nonce, dek, aad or None)
        return ephemeral_pub_bytes + nonce + ct

    def unwrap_dek(self, kek: bytes, wrapped_dek: bytes, aad: bytes = b"") -> bytes:
        ephemeral_pub_bytes = wrapped_dek[:32]
        nonce = wrapped_dek[32:44]
        ct = wrapped_dek[44:]

        recipient_priv = x25519.X25519PrivateKey.from_private_bytes(kek)
        ephemeral_pub = x25519.X25519PublicKey.from_public_bytes(ephemeral_pub_bytes)
        shared = recipient_priv.exchange(ephemeral_pub)

        wrapping_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=ephemeral_pub_bytes,
            info=b"cryptovincibility-kw-x25519",
        ).derive(shared)

        return AESGCM(wrapping_key).decrypt(nonce, ct, aad or None)


class HybridX25519MLKEM768KeyWrapProvider(KeyWrapProvider):
    """Post-quantum hybrid DEK wrapper combining X25519 + ML-KEM-768 via HKDF-SHA256.

    The KEK material stored in KeyRing is 96 bytes:
      - kek[:32]: X25519 private key raw bytes
      - kek[32:96]: ML-KEM-768 private seed bytes
    """

    kek_alg_id = "kw-x25519-mlkem768"
    _MLKEM_CT_SIZE = 1088

    def _split_kek(self, kek: bytes) -> tuple[x25519.X25519PrivateKey, mlkem.MLKEM768PrivateKey]:
        if len(kek) != 96:
            raise ValueError(f"Expected 96-byte hybrid KEK (X25519 + ML-KEM-768), got {len(kek)}")
        x_priv = x25519.X25519PrivateKey.from_private_bytes(kek[:32])
        m_priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(kek[32:96])
        return x_priv, m_priv

    def _derive_wrapping_key(
        self,
        x25519_ss: bytes,
        mlkem_ss: bytes,
        ephemeral_pub_bytes: bytes,
        mlkem_ct: bytes,
    ) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=ephemeral_pub_bytes + mlkem_ct[:32],
            info=b"cryptovincibility-kw-x25519-mlkem768",
        ).derive(x25519_ss + mlkem_ss)

    def wrap_dek(self, kek: bytes, dek: bytes, aad: bytes = b"") -> bytes:
        x_priv, m_priv = self._split_kek(kek)

        ephemeral_priv = x25519.X25519PrivateKey.generate()
        ephemeral_pub_bytes = ephemeral_priv.public_key().public_bytes_raw()
        x25519_ss = ephemeral_priv.exchange(x_priv.public_key())

        mlkem_ss, mlkem_ct = m_priv.public_key().encapsulate()

        wrapping_key = self._derive_wrapping_key(
            x25519_ss=x25519_ss,
            mlkem_ss=mlkem_ss,
            ephemeral_pub_bytes=ephemeral_pub_bytes,
            mlkem_ct=mlkem_ct,
        )
        nonce = os.urandom(12)
        ct = AESGCM(wrapping_key).encrypt(nonce, dek, aad or None)
        return ephemeral_pub_bytes + mlkem_ct + nonce + ct

    def unwrap_dek(self, kek: bytes, wrapped_dek: bytes, aad: bytes = b"") -> bytes:
        x_priv, m_priv = self._split_kek(kek)
        ct_end = 32 + self._MLKEM_CT_SIZE
        ephemeral_pub_bytes = wrapped_dek[:32]
        mlkem_ct = wrapped_dek[32:ct_end]
        nonce = wrapped_dek[ct_end : ct_end + 12]
        ct = wrapped_dek[ct_end + 12 :]

        ephemeral_pub = x25519.X25519PublicKey.from_public_bytes(ephemeral_pub_bytes)
        x25519_ss = x_priv.exchange(ephemeral_pub)
        mlkem_ss = m_priv.decapsulate(mlkem_ct)

        wrapping_key = self._derive_wrapping_key(
            x25519_ss=x25519_ss,
            mlkem_ss=mlkem_ss,
            ephemeral_pub_bytes=ephemeral_pub_bytes,
            mlkem_ct=mlkem_ct,
        )
        return AESGCM(wrapping_key).decrypt(nonce, ct, aad or None)


class AlgorithmRegistry:
    """Central registry mapping algorithm IDs to concrete implementations."""

    def __init__(self) -> None:
        self._aead: dict[str, AEADProvider] = {}
        self._kw: dict[str, KeyWrapProvider] = {}

    def register_aead(self, provider: AEADProvider) -> None:
        self._aead[provider.alg_id] = provider

    def register_key_wrap(self, provider: KeyWrapProvider) -> None:
        self._kw[provider.kek_alg_id] = provider

    def get_aead(self, alg_id: str) -> AEADProvider:
        if alg_id not in self._aead:
            raise UnknownAlgorithmError(f"Unknown AEAD algorithm: {alg_id}")
        return self._aead[alg_id]

    def get_key_wrap(self, kek_alg_id: str) -> KeyWrapProvider:
        if kek_alg_id not in self._kw:
            raise UnknownAlgorithmError(f"Unknown key-wrap algorithm: {kek_alg_id}")
        return self._kw[kek_alg_id]

    @property
    def aead_algorithms(self) -> list[str]:
        return sorted(self._aead.keys())

    @property
    def key_wrap_algorithms(self) -> list[str]:
        return sorted(self._kw.keys())

    @classmethod
    def default(cls) -> AlgorithmRegistry:
        registry = cls()
        registry.register_aead(AESGCMProvider("aes-128-gcm", key_size=16))
        registry.register_aead(AESGCMProvider("aes-256-gcm", key_size=32))
        registry.register_aead(ChaCha20Poly1305Provider())
        registry.register_key_wrap(AESGCMKeyWrapProvider())
        registry.register_key_wrap(X25519KeyWrapProvider())
        registry.register_key_wrap(HybridX25519MLKEM768KeyWrapProvider())
        return registry
