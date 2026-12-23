import base64
import json
import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from cryptovincibility import (
    BatchMigrator,
    CryptoEngine,
    CryptoPolicy,
    GCPKMSAdapter,
    KeyRing,
    KMSBackend,
    SQLColumnStore,
    VaultTransitAdapter,
    create_sidecar_app,
    scan_directory,
)
from cryptovincibility.cli import main


def test_brownfield_legacy_fernet_upgrade() -> None:
    legacy_key = Fernet.generate_key()
    fernet = Fernet(legacy_key)
    legacy_token = fernet.encrypt(b"legacy-ssn-1234")

    ring = KeyRing()
    ring.generate_key("kek-pq", "kw-x25519-mlkem768")
    policy = CryptoPolicy(active_alg="chacha20-poly1305", active_kid="kek-pq")
    engine = CryptoEngine(policy=policy, keyring=ring)

    pt, upgraded = engine.decrypt_and_upgrade_raw(
        legacy_token,
        aad=b"user:42",
        legacy_decryptor=lambda raw, _aad: fernet.decrypt(raw),
    )
    assert pt == b"legacy-ssn-1234"
    assert upgraded is not None
    assert upgraded.alg == "chacha20-poly1305"
    assert upgraded.kek_alg == "kw-x25519-mlkem768"
    assert engine.metrics.upgrade_counts["legacy-raw"] == 1

    # Subsequent read of upgraded envelope returns upgraded=None
    pt2, upgraded2 = engine.decrypt_and_upgrade_raw(upgraded.to_bytes(), aad=b"user:42")
    assert pt2 == b"legacy-ssn-1234"
    assert upgraded2 is None


def test_sql_column_store_migrates_existing_table_in_place() -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, ssn_enc TEXT)")

    ring = KeyRing()
    ring.generate_key("k1", "kw-aes256-gcm")
    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="k1")
    engine = CryptoEngine(policy=policy, keyring=ring)

    for i in range(4):
        env = engine.encrypt(f"ssn-{i}".encode(), aad=f"u-{i}".encode())
        conn.execute(
            "INSERT INTO users (id, email, ssn_enc) VALUES (?, ?, ?)",
            (f"u-{i}", f"u{i}@example.com", env.to_json()),
        )
    conn.commit()

    policy.promote("chacha20-poly1305", deprecate_previous=True)
    col_store = SQLColumnStore(conn=conn, table="users", pk_col="id", enc_col="ssn_enc", aad_col="id")
    migrator = BatchMigrator(engine=engine, store=col_store)
    report = migrator.migrate_all(batch_size=2)
    assert report.upgraded == 4

    # Other columns remain untouched
    row = conn.execute("SELECT email, ssn_enc FROM users WHERE id = 'u-0'").fetchone()
    assert row[0] == "u0@example.com"
    assert '"alg":"chacha20-poly1305"' in row[1]
    conn.close()


def test_vault_transit_and_gcp_kms_adapters() -> None:
    key = os.urandom(32)

    class _FakeVaultTransit:
        def encrypt_data(self, name, plaintext, mount_point="transit", context=None):
            raw = base64.b64decode(plaintext)
            aad = base64.b64decode(context) if context else b""
            nonce = os.urandom(12)
            ct = AESGCM(key).encrypt(nonce, raw, aad or None)
            return {"data": {"ciphertext": "vault:v1:" + base64.b64encode(nonce + ct).decode()}}

        def decrypt_data(self, name, ciphertext, mount_point="transit", context=None):
            blob = base64.b64decode(ciphertext.removeprefix("vault:v1:"))
            aad = base64.b64decode(context) if context else b""
            pt = AESGCM(key).decrypt(blob[:12], blob[12:], aad or None)
            return {"data": {"plaintext": base64.b64encode(pt).decode()}}

    fake_hvac = SimpleNamespace(secrets=SimpleNamespace(transit=_FakeVaultTransit()))
    vault_engine = CryptoEngine(
        policy=CryptoPolicy(active_alg="aes-256-gcm", active_kid="app-key"),
        backend=KMSBackend(VaultTransitAdapter(fake_hvac), kek_alg="vault-transit"),
    )
    env_v = vault_engine.encrypt(b"vault-secret", aad=b"ctx")
    assert env_v.kek_alg == "vault-transit"
    assert vault_engine.decrypt(env_v, aad=b"ctx") == b"vault-secret"

    class _FakeGCPKMS:
        def encrypt(self, request):
            nonce = os.urandom(12)
            aad = request.get("additional_authenticated_data")
            ct = AESGCM(key).encrypt(nonce, request["plaintext"], aad)
            return SimpleNamespace(ciphertext=nonce + ct)

        def decrypt(self, request):
            blob = request["ciphertext"]
            aad = request.get("additional_authenticated_data")
            pt = AESGCM(key).decrypt(blob[:12], blob[12:], aad)
            return SimpleNamespace(plaintext=pt)

    gcp_engine = CryptoEngine(
        policy=CryptoPolicy(active_alg="chacha20-poly1305", active_kid="projects/p/keys/k"),
        backend=KMSBackend(GCPKMSAdapter(_FakeGCPKMS()), kek_alg="gcp-kms"),
    )
    env_g = gcp_engine.encrypt(b"gcp-secret", aad=b"ctx")
    assert gcp_engine.decrypt(env_g, aad=b"ctx") == b"gcp-secret"


def test_crypto_discovery_scanner_and_cli(tmp_path: Path, capsys) -> None:
    (tmp_path / "legacy.py").write_text(
        "import hashlib\nfrom cryptography.fernet import Fernet\nh = hashlib.md5(b'x')\n",
        encoding="utf-8",
    )
    report = scan_directory(tmp_path)
    assert report.files_scanned == 1
    assert report.by_rule["weak-hash-md5"] == 1
    assert report.by_rule["legacy-fernet"] == 1

    assert main(["scan", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["total_findings"] == 2


def test_sidecar_prometheus_metrics() -> None:
    ring = KeyRing()
    ring.generate_key("k1", "kw-aes256-gcm")
    engine = CryptoEngine(policy=CryptoPolicy(active_alg="aes-256-gcm", active_kid="k1"), keyring=ring)
    tc = TestClient(create_sidecar_app(engine=engine))

    tc.post("/v1/encrypt", json={"plaintext_b64": base64.b64encode(b"hi").decode()})
    metrics = tc.get("/metrics")
    assert metrics.status_code == 200
    assert 'cryptovincibility_encrypt_total{alg="aes-256-gcm"} 1' in metrics.text


def test_rewrap_dek_only_preserves_ciphertext_and_rotates_kek() -> None:
    ring = KeyRing()
    ring.generate_key("kek-1", "kw-aes256-gcm")
    ring.generate_key("kek-2", "kw-x25519-mlkem768")

    policy = CryptoPolicy(active_alg="chacha20-poly1305", active_kid="kek-1")
    engine = CryptoEngine(policy=policy, keyring=ring)
    env1 = engine.encrypt(b"large-bulk-payload", aad=b"doc:9")

    # Rotate only KEK (same AEAD chacha20-poly1305)
    policy.promote("chacha20-poly1305", new_active_kid="kek-2", deprecate_previous=True)
    env2 = engine.rewrap(env1, aad=b"doc:9")

    assert env2.alg == env1.alg
    assert env2.nonce == env1.nonce
    assert env2.ciphertext == env1.ciphertext
    assert env2.kid == "kek-2"
    assert env2.kek_alg == "kw-x25519-mlkem768"
    assert engine.decrypt(env2, aad=b"doc:9") == b"large-bulk-payload"


def test_migrator_throttle_ms_and_dashboard_audit_trail(tmp_path: Path) -> None:
    from cryptovincibility.dashboard import DashboardController

    ctrl = DashboardController(
        policy_path=str(tmp_path / "policy.json"),
        keyring_path=str(tmp_path / "keyring.json"),
        db_path=str(tmp_path / "vault.db"),
    )
    ctrl.seed(3)
    ctrl.promote("chacha20-poly1305", "kek-2", "kw-x25519-mlkem768")
    ctrl.migrate()
    ctrl.revoke("aes-128-gcm")
    assert ctrl.audit_log.verify_chain() is True


def test_cas_prevents_lost_update_during_concurrent_write(tmp_path: Path) -> None:
    from cryptovincibility import InMemoryStore, StoredRecord

    ring = KeyRing()
    ring.generate_key("k1", "kw-aes256-gcm")
    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="k1")
    engine = CryptoEngine(policy=policy, keyring=ring)
    store = InMemoryStore()
    old_env = engine.encrypt(b"stale-value", aad=b"r1")
    store.save_record(StoredRecord("r1", old_env, aad=b"r1"))

    policy.promote("chacha20-poly1305", deprecate_previous=True)

    # Simulate a concurrent live write overwriting r1 before migrator commits
    class _RacingStore(InMemoryStore):
        def iter_batches(self, batch_size: int = 500, after_id: str | None = None):
            batches = list(super().iter_batches(batch_size=batch_size, after_id=after_id))
            # Live app writes a fresh value under chacha20-poly1305 mid-migration
            fresh_env = engine.encrypt(b"fresh-live-write", aad=b"r1")
            self.save_record(StoredRecord("r1", fresh_env, aad=b"r1"))
            return iter(batches)

    racing = _RacingStore()
    racing.save_record(StoredRecord("r1", old_env, aad=b"r1"))
    report = BatchMigrator(engine=engine, store=racing).migrate_all()

    assert report.concurrent_skips == 1
    assert report.upgraded == 0
    assert engine.decrypt(racing.get("r1").envelope, aad=b"r1") == b"fresh-live-write"


def test_backup_retention_hold_blocks_premature_revoke() -> None:
    from datetime import datetime, timedelta, timezone
    import pytest
    from cryptovincibility import CryptoPolicyError, InMemoryStore, StoredRecord

    ring = KeyRing()
    ring.generate_key("k1", "kw-aes256-gcm")
    policy = CryptoPolicy(
        active_alg="aes-128-gcm", active_kid="k1", backup_retention_days=30
    )
    engine = CryptoEngine(policy=policy, keyring=ring)
    store = InMemoryStore()
    store.save_record(StoredRecord("r1", engine.encrypt(b"data")))

    policy.promote("chacha20-poly1305", deprecate_previous=True)
    migrator = BatchMigrator(engine=engine, store=store)
    migrator.migrate_all()

    t0 = datetime.now(timezone.utc)
    # Live count is 0, but 30-day backup hold hasn't elapsed
    with pytest.raises(CryptoPolicyError, match="backup retention hold"):
        migrator.safe_revoke("aes-128-gcm", now=t0)

    # 31 days later, safe_revoke succeeds
    migrator.safe_revoke("aes-128-gcm", now=t0 + timedelta(days=31))


def test_force_reencrypt_rotates_dek_and_ciphertext_on_incident() -> None:
    ring = KeyRing()
    ring.generate_key("kek-1", "kw-aes256-gcm")
    ring.generate_key("kek-2", "kw-aes256-gcm")
    policy = CryptoPolicy(active_alg="chacha20-poly1305", active_kid="kek-1")
    engine = CryptoEngine(policy=policy, keyring=ring)

    env1 = engine.encrypt(b"exposed-dek-payload", aad=b"inc:1")
    policy.promote("chacha20-poly1305", new_active_kid="kek-2", deprecate_previous=True)

    env2 = engine.rewrap(env1, aad=b"inc:1", force_reencrypt=True)
    assert env2.kid == "kek-2"
    assert env2.nonce != env1.nonce
    assert env2.ciphertext != env1.ciphertext
    assert engine.decrypt(env2, aad=b"inc:1") == b"exposed-dek-payload"


def test_migrator_retries_transient_kms_throttling_and_blind_index_dual_write() -> None:
    from cryptovincibility import BlindIndex, InMemoryStore, StoredRecord

    bidx = BlindIndex("v1")
    bidx.add_key("v2", promote=True)
    dual = bidx.compute_dual("user@example.com")
    assert set(dual.keys()) == {"v1", "v2"}

    ring = KeyRing()
    ring.generate_key("k1", "kw-aes256-gcm")
    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="k1")
    engine = CryptoEngine(policy=policy, keyring=ring)
    store = InMemoryStore()
    store.save_record(StoredRecord("r1", engine.encrypt(b"ok")))

    policy.promote("chacha20-poly1305", deprecate_previous=True)

    calls = {"n": 0}
    orig_rewrap = engine.rewrap

    def _flaky_rewrap(env, aad=b"", force_reencrypt=False):
        calls["n"] += 1
        if calls["n"] < 3:
            raise TimeoutError("KMS throttled")
        return orig_rewrap(env, aad=aad, force_reencrypt=force_reencrypt)

    engine.rewrap = _flaky_rewrap  # type: ignore[method-assign]
    report = BatchMigrator(engine=engine, store=store).migrate_all(
        max_retries=3, retry_backoff_ms=1
    )
    assert calls["n"] == 3
    assert report.upgraded == 1
