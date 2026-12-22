"""Zero-downtime batch migration and algorithm inventory reporting."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Iterator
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

    def iter_batches(
        self, batch_size: int = 500, after_id: str | None = None
    ) -> Iterator[list[StoredRecord]]:
        """Yield records in cursor-paginated batches to avoid OOM on large tables."""
        records = sorted(self.iter_records(), key=lambda r: r.record_id)
        if after_id is not None:
            records = [r for r in records if r.record_id > after_id]
        for idx in range(0, len(records), batch_size):
            yield records[idx : idx + batch_size]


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
            "SELECT id, envelope_json, aad FROM encrypted_records ORDER BY id"
        ).fetchall()
        return [
            StoredRecord(
                record_id=row[0],
                envelope=Envelope.from_json(row[1]),
                aad=bytes(row[2]),
            )
            for row in rows
        ]

    def iter_batches(
        self, batch_size: int = 500, after_id: str | None = None
    ) -> Iterator[list[StoredRecord]]:
        """Keyset-paginated SQLite streaming (`WHERE id > ? ORDER BY id LIMIT ?`)."""
        cursor_id = after_id
        while True:
            if cursor_id is None:
                rows = self.conn.execute(
                    "SELECT id, envelope_json, aad FROM encrypted_records ORDER BY id LIMIT ?",
                    (batch_size,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT id, envelope_json, aad FROM encrypted_records WHERE id > ? ORDER BY id LIMIT ?",
                    (cursor_id, batch_size),
                ).fetchall()
            if not rows:
                break
            batch = [
                StoredRecord(
                    record_id=row[0],
                    envelope=Envelope.from_json(row[1]),
                    aad=bytes(row[2]),
                )
                for row in rows
            ]
            yield batch
            cursor_id = batch[-1].record_id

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
        """Count stored records grouped by algorithm ID using streaming batches."""
        counts: Counter[str] = Counter()
        for batch in self.store.iter_batches(batch_size=500):
            for rec in batch:
                counts[rec.envelope.alg] += 1
        return dict(counts)

    def safe_revoke(self, alg_id: str) -> None:
        """Pre-flight guarded revoke: refuses to revoke if any record still uses `alg_id`."""
        remaining = self.inventory().get(alg_id, 0)
        self.engine.policy.revoke_safe(alg_id, remaining_count=remaining)
        if self.audit_log is not None:
            self.audit_log.record("safe_revoke", {"alg_id": alg_id, "remaining": remaining})

    def migrate_all(
        self,
        force_all_non_active: bool = False,
        dry_run: bool = False,
        batch_size: int = 500,
        checkpoint_path: str | Path | None = None,
    ) -> MigrationReport:
        """Stream records in cursor-paginated batches with optional resumable checkpoints."""
        ckpt_file = Path(checkpoint_path) if checkpoint_path else None
        after_id: str | None = None
        if ckpt_file is not None and ckpt_file.exists():
            ckpt_data = json.loads(ckpt_file.read_text(encoding="utf-8"))
            after_id = ckpt_data.get("last_record_id")

        before_counts: Counter[str] = Counter()
        after_counts: Counter[str] = Counter()
        total_scanned = 0
        upgraded = 0
        skipped = 0

        for batch in self.store.iter_batches(batch_size=batch_size, after_id=after_id):
            for rec in batch:
                total_scanned += 1
                before_counts[rec.envelope.alg] += 1
                should_upgrade = self.engine.policy.needs_upgrade(
                    rec.envelope.alg, rec.envelope.kid
                )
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

            if ckpt_file is not None and not dry_run and batch:
                ckpt_file.write_text(
                    json.dumps({"last_record_id": batch[-1].record_id}),
                    encoding="utf-8",
                )

        report = MigrationReport(
            total_scanned=total_scanned,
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
                    "batch_size": batch_size,
                    "total_scanned": report.total_scanned,
                    "upgraded": report.upgraded,
                    "skipped": report.skipped,
                    "active_alg": self.engine.policy.active_alg,
                },
            )
        return report
