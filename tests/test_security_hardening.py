from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from cryptovincibility import (
    AuditLogger,
    BatchMigrator,
    CryptoEngine,
    CryptoPolicy,
    InMemoryStore,
    KeyRing,
    RevokedAlgorithmError,
    SignatureKeyStore,
    SignedTimestampAuthority,
    StoredRecord,
    UpgradableSigner,
)


def test_encrypted_keyring_at_rest(tmp_path: Path) -> None:
    ring = KeyRing()
    ring.generate_key("kek-1", "kw-x25519-mlkem768")
    path = tmp_path / "keyring.enc.json"
    ring.save_file(path, passphrase="strong-passphrase-123")

    raw = path.read_text(encoding="utf-8")
    assert "scrypt" in raw
    with pytest.raises(ValueError):
        KeyRing.load_file(path)
    with pytest.raises(InvalidTag):
        KeyRing.load_file(path, passphrase="wrong-passphrase")

    loaded = KeyRing.load_file(path, passphrase="strong-passphrase-123")
    assert loaded.get("kek-1") == ring.get("kek-1")


def test_auto_enforce_sunset_blocks_past_due_algorithm() -> None:
    ring = KeyRing()
    ring.generate_key("k1", "kw-aes256-gcm")
    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="k1", auto_enforce_sunset=True)
    engine = CryptoEngine(policy=policy, keyring=ring)

    env = engine.encrypt(b"sunset-data")
    past = datetime.now(timezone.utc) - timedelta(seconds=5)
    policy.promote("chacha20-poly1305", deprecate_previous=True, sunset_at=past)

    with pytest.raises(RevokedAlgorithmError):
        engine.decrypt(env)


def test_tsa_signed_timestamp_authority_prevents_backdating() -> None:
    tsa = SignedTimestampAuthority()
    ks = SignatureKeyStore()
    signer = UpgradableSigner(ks, tsa=tsa)
    signer.generate_key("sig-1", "ed25519")

    env = signer.sign(b"important-doc", kid="sig-1")
    assert env.tsa_token is not None
    assert signer.verify(b"important-doc", env, tsa_public_key=tsa.public_key_bytes)

    # Wrong TSA public key fails
    other_tsa = SignedTimestampAuthority()
    assert not signer.verify(b"important-doc", env, tsa_public_key=other_tsa.public_key_bytes)


def test_dry_run_migration_and_tamper_evident_audit_log(tmp_path: Path) -> None:
    ring = KeyRing()
    ring.generate_key("k1", "kw-aes256-gcm")
    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="k1")
    engine = CryptoEngine(policy=policy, keyring=ring)
    store = InMemoryStore()
    store.save_record(StoredRecord("r1", engine.encrypt(b"v1")))

    policy.promote("chacha20-poly1305", deprecate_previous=True)
    audit = AuditLogger(tmp_path / "audit.jsonl")
    migrator = BatchMigrator(engine=engine, store=store, audit_log=audit)

    dry = migrator.migrate_all(dry_run=True)
    assert dry.dry_run is True
    assert dry.upgraded == 1
    assert store.get("r1").envelope.alg == "aes-128-gcm"

    real = migrator.migrate_all(dry_run=False)
    assert real.upgraded == 1
    assert store.get("r1").envelope.alg == "chacha20-poly1305"
    assert audit.verify_chain() is True

    # Tampering with audit log breaks hash chain
    tampered = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").replace('"upgraded":1', '"upgraded":99')
    (tmp_path / "audit.jsonl").write_text(tampered, encoding="utf-8")
    assert audit.verify_chain() is False
