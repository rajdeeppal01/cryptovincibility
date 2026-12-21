import base64
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptovincibility import (
    AWSKMSAdapter,
    BatchMigrator,
    CompositeKeyBackend,
    CryptoEngine,
    CryptoPolicy,
    InMemoryStore,
    KeyNotFoundError,
    KeyRing,
    KMSBackend,
    LocalKeyRingBackend,
    StoredRecord,
)


class FakeBoto3KMSClient:
    """Simulates AWS KMS encrypt/decrypt without ever exposing KEKs to the caller."""

    def __init__(self) -> None:
        self._keys: dict[str, bytes] = {
            "arn:aws:kms:us-east-1:123:key/kms-v1": os.urandom(32),
        }

    def encrypt(self, KeyId: str, Plaintext: bytes, EncryptionContext: dict | None = None) -> dict:
        if KeyId not in self._keys:
            raise KeyNotFoundError(f"Unknown KMS key: {KeyId}")
        aad = (
            base64.urlsafe_b64decode(EncryptionContext["aad_b64"] + "==")
            if EncryptionContext
            else b""
        )
        nonce = os.urandom(12)
        ct = AESGCM(self._keys[KeyId]).encrypt(nonce, Plaintext, aad or None)
        return {"CiphertextBlob": nonce + ct}

    def decrypt(self, KeyId: str, CiphertextBlob: bytes, EncryptionContext: dict | None = None) -> dict:
        if KeyId not in self._keys:
            raise KeyNotFoundError(f"Unknown KMS key: {KeyId}")
        aad = (
            base64.urlsafe_b64decode(EncryptionContext["aad_b64"] + "==")
            if EncryptionContext
            else b""
        )
        nonce, ct = CiphertextBlob[:12], CiphertextBlob[12:]
        pt = AESGCM(self._keys[KeyId]).decrypt(nonce, ct, aad or None)
        return {"Plaintext": pt}


def test_kms_backend_encrypt_decrypt_and_aad() -> None:
    kms_backend = KMSBackend(
        client=AWSKMSAdapter(FakeBoto3KMSClient()),
        kek_alg="aws-kms",
    )
    policy = CryptoPolicy(
        active_alg="chacha20-poly1305",
        active_kid="arn:aws:kms:us-east-1:123:key/kms-v1",
    )
    engine = CryptoEngine(policy=policy, backend=kms_backend)

    env = engine.encrypt(b"kms-protected-data", aad=b"tenant:99")
    assert env.kek_alg == "aws-kms"
    assert engine.decrypt(env, aad=b"tenant:99") == b"kms-protected-data"

    with pytest.raises(InvalidTag):
        engine.decrypt(env, aad=b"tenant:wrong")


def test_migrate_from_local_keyring_to_remote_kms() -> None:
    # Start on local KeyRing
    local_ring = KeyRing()
    local_ring.generate_key("local-v1", "kw-aes256-gcm")
    local_backend = LocalKeyRingBackend(local_ring)

    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="local-v1")
    local_engine = CryptoEngine(policy=policy, backend=local_backend)
    store = InMemoryStore()
    for i in range(3):
        aad = f"rec:{i}".encode("utf-8")
        store.save_record(StoredRecord(f"rec:{i}", local_engine.encrypt(b"secret", aad=aad), aad=aad))

    # Cut over to CompositeKeyBackend (primary = KMS, fallback = local KeyRing)
    kms_backend = KMSBackend(client=AWSKMSAdapter(FakeBoto3KMSClient()), kek_alg="aws-kms")
    composite = CompositeKeyBackend(primary=kms_backend, fallbacks=[local_backend])
    policy.promote(
        "aes-256-gcm",
        new_active_kid="arn:aws:kms:us-east-1:123:key/kms-v1",
        deprecate_previous=True,
    )

    migrator = BatchMigrator(engine=CryptoEngine(policy=policy, backend=composite), store=store)
    report = migrator.migrate_all()
    assert report.upgraded == 3
    assert report.by_algorithm_after == {"aes-256-gcm": 3}

    # Now KMS-only engine (no local KeyRing!) can decrypt every record
    kms_only_engine = CryptoEngine(policy=policy, backend=kms_backend)
    for rec in store.iter_records():
        assert rec.envelope.kek_alg == "aws-kms"
        assert kms_only_engine.decrypt(rec.envelope, aad=rec.aad) == b"secret"
