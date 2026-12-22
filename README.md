# cryptovincibility

**Upgradable Cryptography (Crypto-Agility) in Python** — *encryption built so a weakened algorithm can be swapped out like a routine upgrade, not locked in for decades.*

## Capabilities

1. **Self-Describing Envelopes (`Envelope`)**: Versioned, variable-length envelopes supporting both JSON (`to_json`) and compact binary (`to_compact_bytes`, `CV01` wire format) so legacy and modern ciphers coexist in the same table.
2. **Pluggable Providers (`AlgorithmRegistry`)**: Uniform interfaces for AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`) and DEK wrapping (`kw-aes256-gcm`, `kw-x25519-hkdf`, and post-quantum hybrid `kw-x25519-mlkem768`).
3. **Policy-Driven Lifecycle (`CryptoPolicy`)**: Manages `active`, `allowed`, `deprecated`, `quarantine` (alert-only), and `revoked` states with `auto_enforce_sunset` and pre-flight `safe_revoke()`.
4. **Zero-Downtime Migration (`CryptoEngine` + `BatchMigrator`)**:
   - Lazy upgrade on read (`decrypt_and_upgrade`) and brownfield legacy onboarding (`decrypt_and_upgrade_raw`).
   - DEK-only fast rotation (`rewrap_dek_only`) when only the master key changes.
   - Streaming cursor-paginated `BatchMigrator` with `batch_size`, `checkpoint_path`, `throttle_ms`, `dry_run`, and `SQLColumnStore` for migrating existing multi-column SQL tables.
   - Tamper-evident, SHA-256 hash-chained `AuditLogger`.
5. **External KMS Backends (`KMSBackend`, `CompositeKeyBackend`)**: Duck-typed adapters for `AWSKMSAdapter`, `VaultTransitAdapter`, and `GCPKMSAdapter` so KEKs never enter app memory, plus zero-downtime migration from local keyrings to KMS.
6. **Rotatable Blind Indexing (`BlindIndex`)**: Keyed HMAC-SHA256 tokens (`bidx:<kid>:<hex>`) with `lookup_tokens()` for exact-match SQL queries on encrypted columns across key rotations.
7. **Upgradable Signatures & Passwords**:
   - `UpgradableSigner` supporting `ed25519` and post-quantum `ml-dsa-65` with countersignatures and independent `SignedTimestampAuthority` proofs.
   - `UpgradablePasswordHasher` combining lazy `pbkdf2_sha256` → `scrypt` re-hashing on login with outer AEAD envelope wrapping.
8. **SaaS Control Plane & Polyglot Sidecar**:
   - Multi-tenant FastAPI Control Plane (`cryptovincibility.control_plane`) distributing Ed25519-signed policy bundles (`SignedPolicyBundle`) with monotonic `seq` anti-rollback, offline `ControlPlaneClient` caching, and telemetry ingestion.
   - Dockerized polyglot HTTP sidecar (`create_sidecar_app`) with `/v1/encrypt`, `/v1/decrypt`, `/v1/decrypt-and-upgrade`, `/v1/blind-index`, Prometheus `/metrics`, and starter Kubernetes manifests in `deploy/k8s/`.
9. **Discovery Scanner & Web Dashboard**:
   - `cryptovincibility scan <path>` finds weak/legacy crypto primitives across repos.
   - `cryptovincibility dashboard` serves a CSRF-protected local UI with an Executive Summary, 4-step guided tour, live envelope inspector, `Verify & Decrypt All` proof, and downloadable `cryptovincibility-audit-report.md`.

## Quickstart

```bash
pip install -e ".[dev]"
pytest -v
cryptovincibility demo
```

## CLI Operations

```bash
# Local SQLite store + policy lifecycle
cryptovincibility init --alg aes-128-gcm --kid kek-v1
cryptovincibility encrypt --id rec-1 --data "hello world"
cryptovincibility inventory
cryptovincibility promote --alg chacha20-poly1305 --kid kek-v2 --kek-alg kw-x25519-mlkem768
cryptovincibility migrate
cryptovincibility revoke --alg aes-128-gcm
cryptovincibility decrypt --id rec-1

# Scan a repository for legacy/weak cryptography
cryptovincibility scan ./path/to/repo

# Launch local web dashboard (Executive Summary + Live Proof)
cryptovincibility dashboard --port 8765
```

## SaaS Control Plane

```bash
pip install -e ".[saas]"
uvicorn cryptovincibility.control_plane.server:create_control_plane_app --factory --port 8000
```

## Python SDK Example

```python
from cryptovincibility import CryptoEngine, CryptoPolicy, KeyRing

keyring = KeyRing()
keyring.generate_key("kek-v1", kek_alg="kw-aes256-gcm")
keyring.generate_key("kek-v2", kek_alg="kw-x25519-mlkem768")

policy = CryptoPolicy(active_alg="aes-256-gcm", active_kid="kek-v1")
engine = CryptoEngine(policy=policy, keyring=keyring, dek_cache_ttl_seconds=300)

# Encrypt under current policy (compact binary or JSON envelope)
env = engine.encrypt(b"hello crypto-agility", aad=b"user:42")

# Upgrade policy to ChaCha20-Poly1305 + post-quantum hybrid X25519+ML-KEM-768
policy.promote("chacha20-poly1305", new_active_kid="kek-v2", deprecate_previous=True)

# Decrypt old data and transparently receive an upgraded envelope
plaintext, upgraded = engine.decrypt_and_upgrade(env, aad=b"user:42")
```
