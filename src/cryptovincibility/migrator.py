"""Zero-downtime batch migration and algorithm inventory reporting."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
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

    def save_if_unchanged(
        self, record: StoredRecord, expected_old_envelope: Envelope
    ) -> bool:
        """Optimistic CAS update: only write if the stored envelope hasn't changed."""
        self.save_record(record)
        return True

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

    def save_if_unchanged(
        self, record: StoredRecord, expected_old_envelope: Envelope
    ) -> bool:
        current = self._records.get(record.record_id)
        if current is None or current.envelope != expected_old_envelope:
            return False
        self._records[record.record_id] = record
        return True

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

    def save_if_unchanged(
        self, record: StoredRecord, expected_old_envelope: Envelope
    ) -> bool:
        cur = self.conn.execute(
            "UPDATE encrypted_records SET envelope_json = ? WHERE id = ? AND envelope_json = ?",
            (record.envelope.to_json(), record.record_id, expected_old_envelope.to_json()),
        )
        self.conn.commit()
        return cur.rowcount == 1

    def close(self) -> None:
        self.conn.close()


_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _safe_ident(name: str) -> str:
    if not _IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQL identifier: {name!r}")
    return name


class SQLColumnStore(StorageAdapter):
    """Column-mapped adapter for migrating encrypted columns in existing SQL tables."""

    def __init__(
        self,
        conn: Any,
        table: str,
        pk_col: str,
        enc_col: str,
        aad_col: str | None = None,
        param_placeholder: str = "?",
    ) -> None:
        self.conn = conn
        self.table = _safe_ident(table)
        self.pk_col = _safe_ident(pk_col)
        self.enc_col = _safe_ident(enc_col)
        self.aad_col = _safe_ident(aad_col) if aad_col else None
        self._ph = param_placeholder

    def _row_to_record(self, row: tuple[Any, ...]) -> StoredRecord:
        pk = str(row[0])
        raw_env = row[1]
        env = (
            Envelope.from_compact_bytes(raw_env)
            if isinstance(raw_env, (bytes, bytearray)) and bytes(raw_env).startswith(b"CV01")
            else Envelope.from_json(raw_env.decode("utf-8") if isinstance(raw_env, (bytes, bytearray)) else str(raw_env))
        )
        aad = b""
        if self.aad_col and len(row) > 2 and row[2] is not None:
            aad = bytes(row[2]) if isinstance(row[2], (bytes, bytearray)) else str(row[2]).encode("utf-8")
        return StoredRecord(record_id=pk, envelope=env, aad=aad)

    def _select_cols(self) -> str:
        cols = f"{self.pk_col}, {self.enc_col}"
        return f"{cols}, {self.aad_col}" if self.aad_col else cols

    def iter_records(self) -> list[StoredRecord]:
        sql = f"SELECT {self._select_cols()} FROM {self.table} ORDER BY {self.pk_col}"
        rows = self.conn.execute(sql).fetchall()
        return [self._row_to_record(r) for r in rows]

    def iter_batches(
        self, batch_size: int = 500, after_id: str | None = None
    ) -> Iterator[list[StoredRecord]]:
        cursor_id = after_id
        cols = self._select_cols()
        while True:
            if cursor_id is None:
                sql = f"SELECT {cols} FROM {self.table} ORDER BY {self.pk_col} LIMIT {self._ph}"
                rows = self.conn.execute(sql, (batch_size,)).fetchall()
            else:
                sql = (
                    f"SELECT {cols} FROM {self.table} "
                    f"WHERE {self.pk_col} > {self._ph} ORDER BY {self.pk_col} LIMIT {self._ph}"
                )
                rows = self.conn.execute(sql, (cursor_id, batch_size)).fetchall()
            if not rows:
                break
            batch = [self._row_to_record(r) for r in rows]
            yield batch
            cursor_id = batch[-1].record_id

    def save_record(self, record: StoredRecord) -> None:
        sql = f"UPDATE {self.table} SET {self.enc_col} = {self._ph} WHERE {self.pk_col} = {self._ph}"
        self.conn.execute(sql, (record.envelope.to_json(), record.record_id))
        self.conn.commit()

    def save_if_unchanged(
        self, record: StoredRecord, expected_old_envelope: Envelope
    ) -> bool:
        sql = (
            f"UPDATE {self.table} SET {self.enc_col} = {self._ph} "
            f"WHERE {self.pk_col} = {self._ph} AND {self.enc_col} = {self._ph}"
        )
        cur = self.conn.execute(
            sql,
            (record.envelope.to_json(), record.record_id, expected_old_envelope.to_json()),
        )
        self.conn.commit()
        return cur.rowcount == 1


@dataclass(frozen=True, slots=True)
class MigrationReport:
    total_scanned: int
    upgraded: int
    skipped: int
    by_algorithm_before: dict[str, int]
    by_algorithm_after: dict[str, int]
    dry_run: bool = False
    concurrent_skips: int = 0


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

    def safe_revoke(
        self,
        alg_id: str,
        now: datetime | None = None,
        force_ignore_backups: bool = False,
    ) -> None:
        """Pre-flight guarded revoke: checks live records AND backup retention hold."""
        remaining = self.inventory().get(alg_id, 0)
        rule = self.engine.policy.rules.get(alg_id)
        if remaining == 0 and rule is not None and rule.drained_at is None:
            self.engine.policy.mark_drained(alg_id, drained_at=now)
        self.engine.policy.revoke_safe(
            alg_id,
            remaining_count=remaining,
            now=now,
            force_ignore_backups=force_ignore_backups,
        )
        if self.audit_log is not None:
            self.audit_log.record("safe_revoke", {"alg_id": alg_id, "remaining": remaining})

    def _rewrap_with_retry(
        self,
        envelope: Envelope,
        aad: bytes,
        force_reencrypt: bool,
        max_retries: int,
        retry_backoff_ms: int,
    ) -> Envelope:
        attempt = 0
        while True:
            try:
                return self.engine.rewrap(
                    envelope, aad=aad, force_reencrypt=force_reencrypt
                )
            except (OSError, ConnectionError, TimeoutError, RuntimeError):
                if attempt >= max_retries:
                    raise
                if retry_backoff_ms > 0:
                    time.sleep((retry_backoff_ms * (2**attempt)) / 1000.0)
                attempt += 1

    def migrate_all(
        self,
        force_all_non_active: bool = False,
        dry_run: bool = False,
        batch_size: int = 500,
        checkpoint_path: str | Path | None = None,
        throttle_ms: int = 0,
        force_reencrypt: bool = False,
        max_retries: int = 3,
        retry_backoff_ms: int = 100,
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
        concurrent_skips = 0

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
                        new_env = self._rewrap_with_retry(
                            rec.envelope,
                            aad=rec.aad,
                            force_reencrypt=force_reencrypt,
                            max_retries=max_retries,
                            retry_backoff_ms=retry_backoff_ms,
                        )
                        updated = self.store.save_if_unchanged(
                            StoredRecord(record_id=rec.record_id, envelope=new_env, aad=rec.aad),
                            expected_old_envelope=rec.envelope,
                        )
                        if updated:
                            after_counts[new_env.alg] += 1
                            upgraded += 1
                        else:
                            concurrent_skips += 1
                            after_counts[self.engine.policy.active_alg] += 1
                    else:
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
            if throttle_ms > 0 and not dry_run:
                time.sleep(throttle_ms / 1000.0)

        report = MigrationReport(
            total_scanned=total_scanned,
            upgraded=upgraded,
            skipped=skipped,
            by_algorithm_before=dict(before_counts),
            by_algorithm_after=dict(after_counts),
            dry_run=dry_run,
            concurrent_skips=concurrent_skips,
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
