from pathlib import Path

from cryptovincibility import (
    BatchMigrator,
    CryptoEngine,
    CryptoPolicy,
    KeyRing,
    SQLiteStore,
    StoredRecord,
)


def test_sqlite_batch_migration_zero_downtime(tmp_path: Path) -> None:
    db_file = tmp_path / "vault.db"
    store = SQLiteStore(str(db_file))
    try:
        keyring = KeyRing()
        keyring.generate_key("kek-1", "kw-aes256-gcm")
        keyring.generate_key("kek-2", "kw-x25519-hkdf")

        policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="kek-1")
        engine = CryptoEngine(policy=policy, keyring=keyring)
        migrator = BatchMigrator(engine=engine, store=store)

        for i in range(10):
            aad = f"doc:{i}".encode("utf-8")
            env = engine.encrypt(f"payload-{i}".encode("utf-8"), aad=aad)
            store.save_record(StoredRecord(record_id=f"doc:{i}", envelope=env, aad=aad))

        assert migrator.inventory() == {"aes-128-gcm": 10}

        # Upgrade policy and write 2 new records already on aes-256-gcm
        policy.promote("aes-256-gcm", new_active_kid="kek-2", deprecate_previous=True)
        for i in range(10, 12):
            aad = f"doc:{i}".encode("utf-8")
            env = engine.encrypt(f"payload-{i}".encode("utf-8"), aad=aad)
            store.save_record(StoredRecord(record_id=f"doc:{i}", envelope=env, aad=aad))

        report = migrator.migrate_all()
        assert report.total_scanned == 12
        assert report.upgraded == 10
        assert report.skipped == 2
        assert report.by_algorithm_after == {"aes-256-gcm": 12}

        # Safe to revoke aes-128-gcm now
        policy.revoke("aes-128-gcm")
        for rec in store.iter_records():
            pt = engine.decrypt(rec.envelope, aad=rec.aad)
            assert pt.startswith(b"payload-")
    finally:
        store.close()
