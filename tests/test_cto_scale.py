import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cryptovincibility import (
    BatchMigrator,
    BlindIndex,
    CryptoEngine,
    CryptoPolicy,
    CryptoPolicyError,
    Envelope,
    KeyRing,
    SQLiteStore,
    StoredRecord,
    create_sidecar_app,
)


def test_compact_binary_envelope_and_dek_caching() -> None:
    ring = KeyRing()
    ring.generate_key("kek-pq", "kw-x25519-mlkem768")
    policy = CryptoPolicy(active_alg="chacha20-poly1305", active_kid="kek-pq")
    engine = CryptoEngine(
        policy=policy, keyring=ring, dek_cache_ttl_seconds=60.0, dek_cache_max_uses=3
    )

    envelopes = [engine.encrypt(f"row-{i}".encode("utf-8")) for i in range(4)]
    assert engine.metrics.dek_cache_misses == 2  # 1st miss + 4th after max_uses=3
    assert engine.metrics.dek_cache_hits == 2

    # Unique nonces even when DEK is cached
    assert len({e.nonce for e in envelopes}) == 4

    # Compact binary encoding is smaller than JSON+base64 and roundtrips cleanly
    compact = envelopes[0].to_compact_bytes()
    assert len(compact) < len(envelopes[0].to_bytes())
    restored = Envelope.from_compact_bytes(compact)
    assert restored == envelopes[0]
    assert engine.decrypt(restored) == b"row-0"


def test_cursor_batched_migration_checkpoint_and_safe_revoke(tmp_path: Path) -> None:
    store = SQLiteStore(str(tmp_path / "big.db"))
    try:
        ring = KeyRing()
        ring.generate_key("k1", "kw-aes256-gcm")
        policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="k1")
        engine = CryptoEngine(policy=policy, keyring=ring)

        for i in range(7):
            rid = f"rec-{i:03d}"
            store.save_record(StoredRecord(rid, engine.encrypt(b"data", aad=rid.encode()), aad=rid.encode()))

        policy.promote("chacha20-poly1305", deprecate_previous=True)
        policy.quarantine("aes-128-gcm")

        # Quarantine still decrypts and increments quarantine_hits
        first_batch = next(store.iter_batches(batch_size=2))
        assert len(first_batch) == 2
        assert engine.decrypt(first_batch[0].envelope, aad=first_batch[0].aad) == b"data"
        assert engine.metrics.quarantine_hits["aes-128-gcm"] == 1

        migrator = BatchMigrator(engine=engine, store=store)

        # Pre-flight safe_revoke refuses while records remain
        with pytest.raises(CryptoPolicyError):
            migrator.safe_revoke("aes-128-gcm")

        # Resume from checkpoint after rec-003 (only rec-004..006 scanned)
        ckpt = tmp_path / "mig.ckpt"
        ckpt.write_text('{"last_record_id": "rec-003"}', encoding="utf-8")
        partial = migrator.migrate_all(batch_size=2, checkpoint_path=ckpt)
        assert partial.total_scanned == 3
        assert partial.upgraded == 3

        # Full pass migrates remaining rec-000..003, then safe_revoke succeeds
        ckpt.unlink()
        full = migrator.migrate_all(batch_size=2, checkpoint_path=ckpt)
        assert full.total_scanned == 7
        assert full.upgraded == 4
        migrator.safe_revoke("aes-128-gcm")
    finally:
        store.close()


def test_blind_index_rotation_and_polyglot_sidecar() -> None:
    bidx = BlindIndex(active_kid="bidx-v1")
    old_tok = bidx.compute("Alice@Example.com")
    assert old_tok.startswith("bidx:bidx-v1:")

    bidx.add_key("bidx-v2", promote=True)
    new_tok = bidx.compute("alice@example.com")
    assert new_tok.startswith("bidx:bidx-v2:")
    assert old_tok in bidx.lookup_tokens("alice@example.com")
    assert new_tok in bidx.lookup_tokens("alice@example.com")

    ring = KeyRing()
    ring.generate_key("k1", "kw-aes256-gcm")
    policy = CryptoPolicy(active_alg="aes-256-gcm", active_kid="k1")
    engine = CryptoEngine(policy=policy, keyring=ring)

    tc = TestClient(create_sidecar_app(engine=engine, blind_index=bidx))
    assert tc.get("/v1/health").json()["active_alg"] == "aes-256-gcm"

    enc = tc.post(
        "/v1/encrypt",
        json={"plaintext_b64": base64.b64encode(b"polyglot-secret").decode(), "compact": True},
    )
    assert enc.status_code == 200
    compact_b64 = enc.json()["envelope_compact_b64"]

    dec = tc.post("/v1/decrypt", json={"envelope_compact_b64": compact_b64})
    assert dec.status_code == 200
    assert base64.b64decode(dec.json()["plaintext_b64"]) == b"polyglot-secret"

    idx_resp = tc.post("/v1/blind-index", json={"value": "Alice@Example.com"})
    assert idx_resp.status_code == 200
    assert len(idx_resp.json()["lookup_tokens"]) == 2
