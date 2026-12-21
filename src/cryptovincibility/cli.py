"""CLI for running crypto-agility demos and managing encrypted stores."""

from __future__ import annotations

import argparse
import sys

from .engine import CryptoEngine
from .exceptions import RevokedAlgorithmError
from .keyring import KeyRing
from .migrator import BatchMigrator, InMemoryStore, StoredRecord
from .policy import CryptoPolicy


def run_demo() -> int:
    print("=== cryptovincibility: Zero-Downtime Algorithm Upgrade Demo ===\n")

    keyring = KeyRing()
    keyring.generate_key("kek-v1", kek_alg="kw-aes256-gcm")
    keyring.generate_key("kek-v2-x25519", kek_alg="kw-x25519-hkdf")

    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="kek-v1")
    engine = CryptoEngine(policy=policy, keyring=keyring)
    store = InMemoryStore()
    migrator = BatchMigrator(engine=engine, store=store)

    # 1. Encrypt initial records under legacy aes-128-gcm
    for i in range(5):
        env = engine.encrypt(f"sensitive-record-{i}".encode("utf-8"), aad=f"rec-{i}".encode("utf-8"))
        store.save_record(StoredRecord(record_id=f"rec-{i}", envelope=env, aad=f"rec-{i}".encode("utf-8")))
    print(f"1. Initial inventory: {migrator.inventory()}")

    # 2. Promote chacha20-poly1305 + X25519 key-wrapping; deprecate aes-128-gcm
    policy.promote("chacha20-poly1305", new_active_kid="kek-v2-x25519", deprecate_previous=True)
    print("2. Policy updated -> active: chacha20-poly1305 (kek-v2-x25519), deprecated: aes-128-gcm")

    # 3. Lazy upgrade on read for rec-0
    rec0 = store.get("rec-0")
    pt0, upgraded0 = engine.decrypt_and_upgrade(rec0.envelope, aad=rec0.aad)
    assert upgraded0 is not None
    store.save_record(StoredRecord(record_id="rec-0", envelope=upgraded0, aad=rec0.aad))
    print(f"3. Lazy-upgraded rec-0 on read ({pt0.decode()}): inventory={migrator.inventory()}")

    # 4. Batch migrate remaining cold records
    report = migrator.migrate_all()
    print(
        f"4. Batch migration complete: scanned={report.total_scanned}, "
        f"upgraded={report.upgraded}, skipped={report.skipped}, after={report.by_algorithm_after}"
    )

    # 5. Revoke aes-128-gcm and verify all records still decrypt cleanly
    policy.revoke("aes-128-gcm")
    for rec in store.iter_records():
        pt = engine.decrypt(rec.envelope, aad=rec.aad)
        assert pt.startswith(b"sensitive-record-")
    print("5. Revoked aes-128-gcm -> all 5 records still decrypt cleanly!")

    # 6. Verify a stray legacy envelope is blocked
    try:
        engine.decrypt(rec0.envelope, aad=rec0.aad)
    except RevokedAlgorithmError as exc:
        print(f"6. Kill-switch verified: {exc}")

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cryptovincibility",
        description="Policy-driven upgradable cryptography CLI",
    )
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("demo", help="Run an end-to-end zero-downtime algorithm upgrade simulation")

    args = parser.parse_args(argv)
    if args.command == "demo":
        return run_demo()

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
