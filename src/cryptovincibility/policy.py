"""Declarative cryptographic policy with lifecycle states and sunset enforcement."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum

from .exceptions import CryptoPolicyError


class AlgorithmStatus(str, Enum):
    ACTIVE = "active"
    ALLOWED = "allowed"
    DEPRECATED = "deprecated"
    QUARANTINE = "quarantine"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class AlgorithmRule:
    """Lifecycle rule for a single algorithm."""

    alg_id: str
    status: AlgorithmStatus
    sunset_at: datetime | None = None
    drained_at: datetime | None = None

    def is_past_sunset(self, now: datetime | None = None) -> bool:
        if self.sunset_at is None:
            return False
        current = now or datetime.now(timezone.utc)
        return current >= self.sunset_at

    def backup_hold_elapsed(self, retention_days: int, now: datetime | None = None) -> bool:
        if retention_days <= 0:
            return True
        if self.drained_at is None:
            return False
        current = now or datetime.now(timezone.utc)
        return current >= self.drained_at + timedelta(days=retention_days)


@dataclass
class CryptoPolicy:
    """Controls which algorithm and key ID are used for writes vs. reads."""

    active_alg: str
    active_kid: str
    rules: dict[str, AlgorithmRule] = field(default_factory=dict)
    deprecated_kids: set[str] = field(default_factory=set)
    auto_enforce_sunset: bool = False
    backup_retention_days: int = 0

    def __post_init__(self) -> None:
        if self.active_alg not in self.rules:
            self.rules[self.active_alg] = AlgorithmRule(
                alg_id=self.active_alg, status=AlgorithmStatus.ACTIVE
            )
        self.validate()

    def validate(self) -> None:
        active_rule = self.rules.get(self.active_alg)
        if active_rule is None or active_rule.status != AlgorithmStatus.ACTIVE:
            raise CryptoPolicyError(
                f"Active algorithm '{self.active_alg}' must have status 'active'"
            )
        if self.active_kid in self.deprecated_kids:
            raise CryptoPolicyError(
                f"Active key ID '{self.active_kid}' cannot be in deprecated_kids"
            )

    def status_for(self, alg_id: str, now: datetime | None = None) -> AlgorithmStatus:
        rule = self.rules.get(alg_id)
        if rule is None:
            return AlgorithmStatus.REVOKED
        if self.auto_enforce_sunset and rule.status != AlgorithmStatus.ACTIVE and rule.is_past_sunset(now):
            return AlgorithmStatus.REVOKED
        return rule.status

    def needs_upgrade(self, alg_id: str, kid: str) -> bool:
        """Return True if an envelope should be re-encrypted to the active suite."""
        if kid != self.active_kid and kid in self.deprecated_kids:
            return True
        return self.status_for(alg_id) in (AlgorithmStatus.DEPRECATED, AlgorithmStatus.QUARANTINE)

    def promote(
        self,
        new_active_alg: str,
        new_active_kid: str | None = None,
        deprecate_previous: bool = True,
        sunset_at: datetime | None = None,
    ) -> None:
        """Swap the active algorithm (and optionally key ID) in policy."""
        old_alg = self.active_alg
        old_kid = self.active_kid

        if old_alg != new_active_alg:
            self.rules[old_alg] = AlgorithmRule(
                alg_id=old_alg,
                status=AlgorithmStatus.DEPRECATED if deprecate_previous else AlgorithmStatus.ALLOWED,
                sunset_at=sunset_at,
            )

        self.active_alg = new_active_alg
        self.rules[new_active_alg] = AlgorithmRule(
            alg_id=new_active_alg, status=AlgorithmStatus.ACTIVE
        )

        if new_active_kid and new_active_kid != old_kid:
            if deprecate_previous:
                self.deprecated_kids.add(old_kid)
            self.active_kid = new_active_kid
            self.deprecated_kids.discard(new_active_kid)

        self.validate()

    def revoke(self, alg_id: str) -> None:
        """Immediately block an algorithm (kill switch)."""
        if alg_id == self.active_alg:
            raise CryptoPolicyError("Cannot revoke the currently active algorithm; promote another first")
        self.rules[alg_id] = AlgorithmRule(alg_id=alg_id, status=AlgorithmStatus.REVOKED)

    def quarantine(self, alg_id: str) -> None:
        """Place an algorithm into alert-only quarantine before hard revocation."""
        if alg_id == self.active_alg:
            raise CryptoPolicyError("Cannot quarantine the currently active algorithm")
        existing = self.rules.get(alg_id)
        self.rules[alg_id] = AlgorithmRule(
            alg_id=alg_id,
            status=AlgorithmStatus.QUARANTINE,
            sunset_at=existing.sunset_at if existing else None,
        )

    def mark_drained(self, alg_id: str, drained_at: datetime | None = None) -> None:
        """Record when live storage reached 0 records for `alg_id` (starts backup hold)."""
        existing = self.rules.get(alg_id)
        if existing is None:
            return
        self.rules[alg_id] = AlgorithmRule(
            alg_id=alg_id,
            status=existing.status,
            sunset_at=existing.sunset_at,
            drained_at=drained_at or datetime.now(timezone.utc),
        )

    def revoke_safe(
        self,
        alg_id: str,
        remaining_count: int,
        now: datetime | None = None,
        force_ignore_backups: bool = False,
    ) -> None:
        """Pre-flight guarded revoke: checks live records AND backup retention hold."""
        if remaining_count > 0:
            raise CryptoPolicyError(
                f"Refusing to revoke '{alg_id}': {remaining_count} records still depend on it"
            )
        rule = self.rules.get(alg_id)
        if (
            self.backup_retention_days > 0
            and not force_ignore_backups
            and (rule is None or not rule.backup_hold_elapsed(self.backup_retention_days, now))
        ):
            raise CryptoPolicyError(
                f"Refusing to revoke '{alg_id}': backup retention hold ({self.backup_retention_days} days) has not elapsed"
            )
        self.revoke(alg_id)

    def past_sunset_algorithms(self, now: datetime | None = None) -> list[str]:
        return [
            alg_id
            for alg_id, rule in self.rules.items()
            if rule.status != AlgorithmStatus.REVOKED and rule.is_past_sunset(now)
        ]

    def to_json(self) -> str:
        payload = {
            "active_alg": self.active_alg,
            "active_kid": self.active_kid,
            "auto_enforce_sunset": self.auto_enforce_sunset,
            "backup_retention_days": self.backup_retention_days,
            "deprecated_kids": sorted(self.deprecated_kids),
            "rules": {
                alg_id: {
                    "status": rule.status.value,
                    "sunset_at": rule.sunset_at.isoformat() if rule.sunset_at else None,
                    "drained_at": rule.drained_at.isoformat() if rule.drained_at else None,
                }
                for alg_id, rule in self.rules.items()
            },
        }
        return json.dumps(payload, indent=2)

    @classmethod
    def from_json(cls, raw: str) -> CryptoPolicy:
        data = json.loads(raw)
        rules: dict[str, AlgorithmRule] = {}
        for alg_id, item in data.get("rules", {}).items():
            sunset_raw = item.get("sunset_at")
            sunset_dt = datetime.fromisoformat(sunset_raw) if sunset_raw else None
            drained_raw = item.get("drained_at")
            drained_dt = datetime.fromisoformat(drained_raw) if drained_raw else None
            rules[alg_id] = AlgorithmRule(
                alg_id=alg_id,
                status=AlgorithmStatus(item["status"]),
                sunset_at=sunset_dt,
                drained_at=drained_dt,
            )
        return cls(
            active_alg=data["active_alg"],
            active_kid=data["active_kid"],
            rules=rules,
            deprecated_kids=set(data.get("deprecated_kids", [])),
            auto_enforce_sunset=bool(data.get("auto_enforce_sunset", False)),
            backup_retention_days=int(data.get("backup_retention_days", 0)),
        )
