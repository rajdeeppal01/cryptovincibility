"""cryptovincibility: Policy-driven upgradable cryptography (crypto-agility) in Python."""

from .blind_index import BlindIndex
from .dashboard import DashboardController, create_dashboard_server
from .engine import CryptoEngine, EngineMetrics
from .envelope import Envelope
from .exceptions import (
    CryptoPolicyError,
    CryptovincibilityError,
    EnvelopeError,
    KeyNotFoundError,
    RevokedAlgorithmError,
    UnknownAlgorithmError,
)
from .keyring import KeyRecord, KeyRing
from .kms import AWSKMSAdapter, CompositeKeyBackend, KeyBackend, KMSBackend, LocalKeyRingBackend
from .migrator import (
    AuditLogger,
    BatchMigrator,
    InMemoryStore,
    MigrationReport,
    SQLiteStore,
    StoredRecord,
)
from .passwords import UpgradablePasswordHasher
from .policy import AlgorithmRule, AlgorithmStatus, CryptoPolicy
from .providers import AEADProvider, AlgorithmRegistry, KeyWrapProvider
from .sidecar import create_sidecar_app
from .signatures import (
    Ed25519SignatureProvider,
    MLDSA65SignatureProvider,
    SignatureEnvelope,
    SignatureKeyStore,
    SignatureProvider,
    SignedTimestampAuthority,
    TimestampToken,
    UpgradableSigner,
)

__all__ = [
    "AEADProvider",
    "AlgorithmRegistry",
    "AlgorithmRule",
    "AlgorithmStatus",
    "AuditLogger",
    "AWSKMSAdapter",
    "BatchMigrator",
    "BlindIndex",
    "CompositeKeyBackend",
    "CryptoEngine",
    "CryptoPolicy",
    "CryptoPolicyError",
    "CryptovincibilityError",
    "DashboardController",
    "Ed25519SignatureProvider",
    "EngineMetrics",
    "Envelope",
    "EnvelopeError",
    "InMemoryStore",
    "KeyBackend",
    "KeyNotFoundError",
    "KeyRecord",
    "KeyRing",
    "KeyWrapProvider",
    "KMSBackend",
    "LocalKeyRingBackend",
    "MigrationReport",
    "MLDSA65SignatureProvider",
    "RevokedAlgorithmError",
    "SignatureEnvelope",
    "SignatureKeyStore",
    "SignatureProvider",
    "SignedTimestampAuthority",
    "SQLiteStore",
    "StoredRecord",
    "TimestampToken",
    "UnknownAlgorithmError",
    "UpgradablePasswordHasher",
    "UpgradableSigner",
    "create_dashboard_server",
    "create_sidecar_app",
]
