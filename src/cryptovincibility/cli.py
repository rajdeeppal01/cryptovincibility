"""CLI for running crypto-agility demos and operating encrypted SQLite stores."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import CryptoEngine
from .dashboard import create_dashboard_server
from .exceptions import CryptovincibilityError, RevokedAlgorithmError
from .keyring import KeyRing
from .migrator import BatchMigrator, InMemoryStore, SQLiteStore, StoredRecord
from .policy import CryptoPolicy
from .scanner import scan_directory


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
        store.save_record(
            StoredRecord(record_id=f"rec-{i}", envelope=env, aad=f"rec-{i}".encode("utf-8"))
        )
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


def _load_policy(path: str) -> CryptoPolicy:
    return CryptoPolicy.from_json(Path(path).read_text(encoding="utf-8"))


def _save_policy(path: str, policy: CryptoPolicy) -> None:
    Path(path).write_text(policy.to_json() + "\n", encoding="utf-8")


def _load_keyring(path: str) -> KeyRing:
    return KeyRing.from_json(Path(path).read_text(encoding="utf-8"))


def _save_keyring(path: str, keyring: KeyRing) -> None:
    Path(path).write_text(keyring.to_json() + "\n", encoding="utf-8")


def _cmd_init(args: argparse.Namespace) -> int:
    keyring = KeyRing()
    keyring.generate_key(args.kid, kek_alg=args.kek_alg)
    policy = CryptoPolicy(active_alg=args.alg, active_kid=args.kid)
    _save_keyring(args.keyring, keyring)
    _save_policy(args.policy, policy)
    print(json.dumps({"status": "initialized", "active_alg": args.alg, "active_kid": args.kid}))
    return 0


def _cmd_encrypt(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    keyring = _load_keyring(args.keyring)
    engine = CryptoEngine(policy=policy, keyring=keyring)
    store = SQLiteStore(args.db)
    try:
        aad = args.id.encode("utf-8")
        env = engine.encrypt(args.data.encode("utf-8"), aad=aad)
        store.save_record(StoredRecord(record_id=args.id, envelope=env, aad=aad))
        print(json.dumps({"id": args.id, "alg": env.alg, "kid": env.kid, "kek_alg": env.kek_alg}))
        return 0
    finally:
        store.close()


def _cmd_decrypt(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    keyring = _load_keyring(args.keyring)
    engine = CryptoEngine(policy=policy, keyring=keyring)
    store = SQLiteStore(args.db)
    try:
        matches = [r for r in store.iter_records() if r.record_id == args.id]
        if not matches:
            print(f"Record '{args.id}' not found", file=sys.stderr)
            return 1
        rec = matches[0]
        if args.lazy_upgrade:
            pt, upgraded = engine.decrypt_and_upgrade(rec.envelope, aad=rec.aad)
            if upgraded is not None:
                store.save_record(StoredRecord(record_id=rec.record_id, envelope=upgraded, aad=rec.aad))
        else:
            pt = engine.decrypt(rec.envelope, aad=rec.aad)
        print(pt.decode("utf-8"))
        return 0
    finally:
        store.close()


def _cmd_inventory(args: argparse.Namespace) -> int:
    store = SQLiteStore(args.db)
    try:
        counts: dict[str, int] = {}
        for rec in store.iter_records():
            counts[rec.envelope.alg] = counts.get(rec.envelope.alg, 0) + 1
        print(json.dumps(counts, sort_keys=True))
        return 0
    finally:
        store.close()


def _cmd_promote(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    keyring = _load_keyring(args.keyring)

    if args.kid and args.kid not in keyring.key_ids:
        keyring.generate_key(args.kid, kek_alg=args.kek_alg)
        _save_keyring(args.keyring, keyring)

    policy.promote(
        new_active_alg=args.alg,
        new_active_kid=args.kid,
        deprecate_previous=not args.keep_previous_allowed,
    )
    _save_policy(args.policy, policy)
    print(json.dumps({"active_alg": policy.active_alg, "active_kid": policy.active_kid}))
    return 0


def _cmd_migrate(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    keyring = _load_keyring(args.keyring)
    engine = CryptoEngine(policy=policy, keyring=keyring)
    store = SQLiteStore(args.db)
    try:
        migrator = BatchMigrator(engine=engine, store=store)
        report = migrator.migrate_all(force_all_non_active=args.force)
        print(
            json.dumps(
                {
                    "total_scanned": report.total_scanned,
                    "upgraded": report.upgraded,
                    "skipped": report.skipped,
                    "before": report.by_algorithm_before,
                    "after": report.by_algorithm_after,
                },
                sort_keys=True,
            )
        )
        return 0
    finally:
        store.close()


def _cmd_revoke(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    policy.revoke(args.alg)
    _save_policy(args.policy, policy)
    print(json.dumps({"revoked": args.alg}))
    return 0


def _cmd_dashboard(args: argparse.Namespace) -> int:
    server = create_dashboard_server(
        policy_path=args.policy,
        keyring_path=args.keyring,
        db_path=args.db,
        host=args.host,
        port=args.port,
    )
    print(f"cryptovincibility dashboard running at http://{args.host}:{args.port}")
    print(f"Session CSRF token: {getattr(server, 'session_token', '')}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_directory(args.path)
    print(
        json.dumps(
            {
                "files_scanned": report.files_scanned,
                "total_findings": len(report.findings),
                "by_severity": report.by_severity,
                "by_rule": report.by_rule,
                "findings": [
                    {
                        "file": f.file,
                        "line": f.line,
                        "rule_id": f.rule_id,
                        "severity": f.severity,
                        "snippet": f.snippet,
                    }
                    for f in report.findings[:100]
                ],
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptovincibility",
        description="Policy-driven upgradable cryptography CLI",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("demo", help="Run an end-to-end zero-downtime algorithm upgrade simulation")

    p_init = sub.add_parser("init", help="Initialize policy.json and keyring.json")
    p_init.add_argument("--policy", default="policy.json")
    p_init.add_argument("--keyring", default="keyring.json")
    p_init.add_argument("--alg", default="aes-256-gcm")
    p_init.add_argument("--kid", default="kek-v1")
    p_init.add_argument("--kek-alg", default="kw-aes256-gcm")

    p_enc = sub.add_parser("encrypt", help="Encrypt a record into SQLiteStore")
    p_enc.add_argument("--policy", default="policy.json")
    p_enc.add_argument("--keyring", default="keyring.json")
    p_enc.add_argument("--db", default="vault.db")
    p_enc.add_argument("--id", required=True)
    p_enc.add_argument("--data", required=True)

    p_dec = sub.add_parser("decrypt", help="Decrypt a record from SQLiteStore")
    p_dec.add_argument("--policy", default="policy.json")
    p_dec.add_argument("--keyring", default="keyring.json")
    p_dec.add_argument("--db", default="vault.db")
    p_dec.add_argument("--id", required=True)
    p_dec.add_argument("--lazy-upgrade", action="store_true")

    p_inv = sub.add_parser("inventory", help="Show record counts by algorithm in SQLiteStore")
    p_inv.add_argument("--db", default="vault.db")

    p_prom = sub.add_parser("promote", help="Promote a new active algorithm/key in policy")
    p_prom.add_argument("--policy", default="policy.json")
    p_prom.add_argument("--keyring", default="keyring.json")
    p_prom.add_argument("--alg", required=True)
    p_prom.add_argument("--kid", default=None)
    p_prom.add_argument("--kek-alg", default="kw-x25519-mlkem768")
    p_prom.add_argument("--keep-previous-allowed", action="store_true")

    p_mig = sub.add_parser("migrate", help="Batch-migrate deprecated records in SQLiteStore")
    p_mig.add_argument("--policy", default="policy.json")
    p_mig.add_argument("--keyring", default="keyring.json")
    p_mig.add_argument("--db", default="vault.db")
    p_mig.add_argument("--force", action="store_true")

    p_rev = sub.add_parser("revoke", help="Revoke an algorithm in policy (kill switch)")
    p_rev.add_argument("--policy", default="policy.json")
    p_rev.add_argument("--alg", required=True)

    p_dash = sub.add_parser("dashboard", help="Serve a local web UI dashboard")
    p_dash.add_argument("--policy", default="policy.json")
    p_dash.add_argument("--keyring", default="keyring.json")
    p_dash.add_argument("--db", default="vault.db")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=8765)

    p_scan = sub.add_parser("scan", help="Scan a repository for weak/legacy cryptography")
    p_scan.add_argument("path", nargs="?", default=".")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    handlers = {
        "demo": lambda _a: run_demo(),
        "init": _cmd_init,
        "encrypt": _cmd_encrypt,
        "decrypt": _cmd_decrypt,
        "inventory": _cmd_inventory,
        "promote": _cmd_promote,
        "migrate": _cmd_migrate,
        "revoke": _cmd_revoke,
        "dashboard": _cmd_dashboard,
        "scan": _cmd_scan,
    }
    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        return 1

    try:
        return handler(args)
    except CryptovincibilityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
