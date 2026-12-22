"""Zero-downtime batch migration and algorithm inventory reporting."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .engine import CryptoEngine
from .envelope import Envelope


@dataclass(frozen=True, slots=True)
class StoredRecord:
    record_id: str
    envelope: Envelope
    aad: bytes = b""


class StorageAdapter(ABC):
    """Abstract storage backend for encrypted envelopes."""

    @abstractmethod
    def iter_records(self) -> list[StoredRecord]:
        """Return all stored records."""

    @abstractmethod
    def save_record(self, record: StoredRecord) -> None:
        """Persist an updated record."""


class InMemoryStore(StorageAdapter):
    """Simple in-memory store for testing and demos."""

    def __init__(self) -> None:
        self._records: dict[str, StoredRecord] = {}

    def iter_records(self) -> list[StoredRecord]:
        return list(self._records.values())

    def save_record(self, record: StoredRecord) -> None:
        self._records[record.record_id] = record

    def get(self, record_id: str) -> StoredRecord:
        return self._records[record_id]


class SQLiteStore(StorageAdapter):
    """SQLite-backed variable-length envelope store."""

    def __init__(self, db_path: str) -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS encrypted_records (
                id TEXT PRIMARY KEY,
                envelope_json TEXT NOT NULL,
                aad BLOB NOT NULL DEFAULT x''
            )
            """
        )
        self.conn.commit()

    def iter_records(self) -> list[StoredRecord]:
        rows = self.conn.execute(
            "SELECT id, envelope_json, aad FROM encrypted_records"
        ).fetchall()
        return [
            StoredRecord(
                record_id=row[0],
                envelope=Envelope.from_json(row[1]),
                aad=bytes(row[2]),
            )
            for row in rows
        ]

    def save_record(self, record: StoredRecord) -> None:
        self.conn.execute(
            """
            INSERT INTO encrypted_records (id, envelope_json, aad)
            VALUES (?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                envelope_json = excluded.envelope_json,
                aad = excluded.aad
            """,
            (record.record_id, record.envelope.to_json(), record.aad),
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


@dataclass(frozen=True, slots=True)
class MigrationReport:
    total_scanned: int
    upgraded: int
    skipped: int
    by_algorithm_before: dict[str, int]
    by_algorithm_after: dict[str, int]
    dry_run: bool = False


class AuditLogger:
    """Append-only hash-chained JSONL audit log for cryptographic operations."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self._last_hash = self._read_tail_hash()

    def _read_tail_hash(self) -> str:
        if not self.log_path.exists():
            return "0" * 64
        lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return "0" * 64
        return str(json.loads(lines[-1])["entry_hash"])

    def record(self, event: str, details: dict[str, Any]) -> str:
        body = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "details": details,
            "prev_hash": self._last_hash,
        }
        canonical = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        entry = {**body, "entry_hash": entry_hash}
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n")
        self._last_hash = entry_hash
        return entry_hash

    def verify_chain(self) -> bool:
        if not self.log_path.exists():
            return True
        expected_prev = "0" * 64
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry["prev_hash"] != expected_prev:
                return False
            body = {
                "timestamp": entry["timestamp"],
                "event": entry["event"],
                "details": entry["details"],
                "prev_hash": entry["prev_hash"],
            }
            canonical = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
            if hashlib.sha256(canonical).hexdigest() != entry["entry_hash"]:
                return False
            expected_prev = entry["entry_hash"]
        return True


class BatchMigrator:
    """Scans stored envelopes and upgrades deprecated algorithms/keys in batches."""

    def __init__(
        self,
        engine: CryptoEngine,
        store: StorageAdapter,
        audit_log: AuditLogger | None = None,
    ) -> None:
        self.engine = engine
        self.store = store
        self.audit_log = audit_log

    def inventory(self) -> dict[str, int]:
        """Count stored records grouped by algorithm ID."""
        counts: Counter[str] = Counter()
        for rec in self.store.iter_records():
            counts[rec.envelope.alg] += 1
        return dict(counts)

    def migrate_all(
        self, force_all_non_active: bool = False, dry_run: bool = False
    ) -> MigrationReport:
        """Upgrade all deprecated (or all non-active) records to the active suite."""
        records = self.store.iter_records()
        before_counts: Counter[str] = Counter()
        after_counts: Counter[str] = Counter()
        upgraded = 0
        skipped = 0

        for rec in records:
            before_counts[rec.envelope.alg] += 1
            should_upgrade = self.engine.policy.needs_upgrade(rec.envelope.alg, rec.envelope.kid)
            if force_all_non_active and (
                rec.envelope.alg != self.engine.policy.active_alg
                or rec.envelope.kid != self.engine.policy.active_kid
            ):
                should_upgrade = True

            if should_upgrade:
                if not dry_run:
                    new_env = self.engine.rewrap(rec.envelope, aad=rec.aad)
                    self.store.save_record(
                        StoredRecord(record_id=rec.record_id, envelope=new_env, aad=rec.aad)
                    )
                after_counts[self.engine.policy.active_alg] += 1
                upgraded += 1
            else:
                after_counts[rec.envelope.alg] += 1
                skipped += 1

        report = MigrationReport(
            total_scanned=len(records),
            upgraded=upgraded,
            skipped=skipped,
            by_algorithm_before=dict(before_counts),
            by_algorithm_after=dict(after_counts),
            dry_run=dry_run,
        )
        if self.audit_log is not None:
            self.audit_log.record(
                "batch_migration",
                {
                    "dry_run": dry_run,
                    "total_scanned": report.total_scanned,
                    "upgraded": report.upgraded,
                    "skipped": report.skipped,
                    "active_alg": self.engine.policy.active_alg,
                },
            )
        return report
