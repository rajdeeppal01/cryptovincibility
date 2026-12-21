"""Zero-downtime batch migration and algorithm inventory reporting."""

from __future__ import annotations

import sqlite3
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass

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


class BatchMigrator:
    """Scans stored envelopes and upgrades deprecated algorithms/keys in batches."""

    def __init__(self, engine: CryptoEngine, store: StorageAdapter) -> None:
        self.engine = engine
        self.store = store

    def inventory(self) -> dict[str, int]:
        """Count stored records grouped by algorithm ID."""
        counts: Counter[str] = Counter()
        for rec in self.store.iter_records():
            counts[rec.envelope.alg] += 1
        return dict(counts)

    def migrate_all(self, force_all_non_active: bool = False) -> MigrationReport:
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
                new_env = self.engine.rewrap(rec.envelope, aad=rec.aad)
                self.store.save_record(
                    StoredRecord(record_id=rec.record_id, envelope=new_env, aad=rec.aad)
                )
                after_counts[new_env.alg] += 1
                upgraded += 1
            else:
                after_counts[rec.envelope.alg] += 1
                skipped += 1

        return MigrationReport(
            total_scanned=len(records),
            upgraded=upgraded,
            skipped=skipped,
            by_algorithm_before=dict(before_counts),
            by_algorithm_after=dict(after_counts),
        )
