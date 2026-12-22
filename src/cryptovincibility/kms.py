"""External KMS / Vault backend abstractions for keeping KEKs out of app memory."""

from __future__ import annotations

import base64
from abc import ABC, abstractmethod
from typing import Any, Protocol

from .exceptions import KeyNotFoundError
from .keyring import KeyRing
from .providers import AlgorithmRegistry


class KeyBackend(ABC):
    """Abstract DEK-wrapping backend (local KeyRing or remote KMS/HSM)."""

    @abstractmethod
    def wrap_dek(self, kid: str, dek: bytes, aad: bytes = b"") -> tuple[str, bytes]:
        """Wrap a DEK under `kid` and return `(kek_alg, wrapped_dek)`."""

    @abstractmethod
    def unwrap_dek(
        self, kid: str, kek_alg: str, wrapped_dek: bytes, aad: bytes = b""
    ) -> bytes:
        """Unwrap `wrapped_dek` using `kid` and return the plaintext DEK."""


class LocalKeyRingBackend(KeyBackend):
    """KeyBackend backed by an in-memory/JSON KeyRing and AlgorithmRegistry."""

    def __init__(self, keyring: KeyRing, registry: AlgorithmRegistry | None = None) -> None:
        self.keyring = keyring
        self.registry = registry or AlgorithmRegistry.default()

    def wrap_dek(self, kid: str, dek: bytes, aad: bytes = b"") -> tuple[str, bytes]:
        kek_record = self.keyring.get(kid)
        kw = self.registry.get_key_wrap(kek_record.kek_alg)
        wrapped = kw.wrap_dek(kek_record.key_bytes, dek, aad=aad)
        return kek_record.kek_alg, wrapped

    def unwrap_dek(
        self, kid: str, kek_alg: str, wrapped_dek: bytes, aad: bytes = b""
    ) -> bytes:
        kek_record = self.keyring.get(kid)
        kw = self.registry.get_key_wrap(kek_alg)
        return kw.unwrap_dek(kek_record.key_bytes, wrapped_dek, aad=aad)


class RemoteKMSClient(Protocol):
    """Minimal protocol for remote KMS / HSM / Vault wrap & unwrap operations."""

    def encrypt_dek(self, key_id: str, plaintext_dek: bytes, aad: bytes) -> bytes: ...

    def decrypt_dek(self, key_id: str, ciphertext_dek: bytes, aad: bytes) -> bytes: ...


class KMSBackend(KeyBackend):
    """KeyBackend that delegates DEK wrapping to a remote KMS without exposing KEKs."""

    def __init__(
        self,
        client: RemoteKMSClient,
        kek_alg: str = "kms-remote",
    ) -> None:
        self.client = client
        self.kek_alg = kek_alg

    def wrap_dek(self, kid: str, dek: bytes, aad: bytes = b"") -> tuple[str, bytes]:
        wrapped = self.client.encrypt_dek(key_id=kid, plaintext_dek=dek, aad=aad)
        return self.kek_alg, wrapped

    def unwrap_dek(
        self, kid: str, kek_alg: str, wrapped_dek: bytes, aad: bytes = b""
    ) -> bytes:
        return self.client.decrypt_dek(key_id=kid, ciphertext_dek=wrapped_dek, aad=aad)


class AWSKMSAdapter:
    """Duck-typed adapter for a boto3 KMS client (`boto3.client('kms')`)."""

    def __init__(self, boto3_kms_client: Any) -> None:
        self._kms = boto3_kms_client

    def encrypt_dek(self, key_id: str, plaintext_dek: bytes, aad: bytes) -> bytes:
        kwargs: dict[str, Any] = {"KeyId": key_id, "Plaintext": plaintext_dek}
        if aad:
            kwargs["EncryptionContext"] = {
                "aad_b64": base64.urlsafe_b64encode(aad).decode("ascii")
            }
        resp = self._kms.encrypt(**kwargs)
        return bytes(resp["CiphertextBlob"])

    def decrypt_dek(self, key_id: str, ciphertext_dek: bytes, aad: bytes) -> bytes:
        kwargs: dict[str, Any] = {"KeyId": key_id, "CiphertextBlob": ciphertext_dek}
        if aad:
            kwargs["EncryptionContext"] = {
                "aad_b64": base64.urlsafe_b64encode(aad).decode("ascii")
            }
        resp = self._kms.decrypt(**kwargs)
        return bytes(resp["Plaintext"])


class VaultTransitAdapter:
    """Duck-typed adapter for an `hvac.Client` using HashiCorp Vault Transit."""

    def __init__(self, hvac_client: Any, mount_point: str = "transit") -> None:
        self._client = hvac_client
        self._mount = mount_point

    def encrypt_dek(self, key_id: str, plaintext_dek: bytes, aad: bytes) -> bytes:
        kwargs: dict[str, Any] = {
            "name": key_id,
            "plaintext": base64.b64encode(plaintext_dek).decode("ascii"),
            "mount_point": self._mount,
        }
        if aad:
            kwargs["context"] = base64.b64encode(aad).decode("ascii")
        resp = self._client.secrets.transit.encrypt_data(**kwargs)
        return str(resp["data"]["ciphertext"]).encode("utf-8")

    def decrypt_dek(self, key_id: str, ciphertext_dek: bytes, aad: bytes) -> bytes:
        kwargs: dict[str, Any] = {
            "name": key_id,
            "ciphertext": ciphertext_dek.decode("utf-8"),
            "mount_point": self._mount,
        }
        if aad:
            kwargs["context"] = base64.b64encode(aad).decode("ascii")
        resp = self._client.secrets.transit.decrypt_data(**kwargs)
        return base64.b64decode(resp["data"]["plaintext"])


class GCPKMSAdapter:
    """Duck-typed adapter for `google.cloud.kms.KeyManagementServiceClient`."""

    def __init__(self, gcp_kms_client: Any) -> None:
        self._kms = gcp_kms_client

    def encrypt_dek(self, key_id: str, plaintext_dek: bytes, aad: bytes) -> bytes:
        req: dict[str, Any] = {"name": key_id, "plaintext": plaintext_dek}
        if aad:
            req["additional_authenticated_data"] = aad
        resp = self._kms.encrypt(request=req)
        return bytes(resp.ciphertext)

    def decrypt_dek(self, key_id: str, ciphertext_dek: bytes, aad: bytes) -> bytes:
        req: dict[str, Any] = {"name": key_id, "ciphertext": ciphertext_dek}
        if aad:
            req["additional_authenticated_data"] = aad
        resp = self._kms.decrypt(request=req)
        return bytes(resp.plaintext)


class CompositeKeyBackend(KeyBackend):
    """Routes writes to a primary backend while reading from any registered backend.

    Enables zero-downtime migration from a local KeyRing to an external KMS (or
    between KMS providers) by prefix or fallback lookup.
    """

    def __init__(
        self,
        primary: KeyBackend,
        fallbacks: list[KeyBackend] | None = None,
    ) -> None:
        self.primary = primary
        self.fallbacks = fallbacks or []

    def wrap_dek(self, kid: str, dek: bytes, aad: bytes = b"") -> tuple[str, bytes]:
        return self.primary.wrap_dek(kid, dek, aad=aad)

    def unwrap_dek(
        self, kid: str, kek_alg: str, wrapped_dek: bytes, aad: bytes = b""
    ) -> bytes:
        for backend in (self.primary, *self.fallbacks):
            try:
                return backend.unwrap_dek(kid, kek_alg, wrapped_dek, aad=aad)
            except KeyNotFoundError:
                continue
        raise KeyNotFoundError(f"Key ID '{kid}' not found in any configured KeyBackend")
