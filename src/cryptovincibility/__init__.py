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
from .kms import (
    AWSKMSAdapter,
    CompositeKeyBackend,
    GCPKMSAdapter,
    KeyBackend,
    KMSBackend,
    LocalKeyRingBackend,
    VaultTransitAdapter,
)
from .migrator import (
    AuditLogger,
    BatchMigrator,
    InMemoryStore,
    MigrationReport,
    SQLColumnStore,
    SQLiteStore,
    StoredRecord,
)
from .passwords import UpgradablePasswordHasher
from .policy import AlgorithmRule, AlgorithmStatus, CryptoPolicy
from .providers import AEADProvider, AlgorithmRegistry, KeyWrapProvider
from .scanner import ScanFinding, ScanReport, scan_directory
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
    "GCPKMSAdapter",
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
    "ScanFinding",
    "ScanReport",
    "SignatureEnvelope",
    "SignatureKeyStore",
    "SignatureProvider",
    "SignedTimestampAuthority",
    "SQLColumnStore",
    "SQLiteStore",
    "StoredRecord",
    "TimestampToken",
    "UnknownAlgorithmError",
    "UpgradablePasswordHasher",
    "UpgradableSigner",
    "VaultTransitAdapter",
    "create_dashboard_server",
    "create_sidecar_app",
    "scan_directory",
]
