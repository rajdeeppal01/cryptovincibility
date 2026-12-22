# cryptovincibility

**Upgradable Cryptography (Crypto-Agility) in Python** — *encryption built so a weakened algorithm can be swapped out like a routine upgrade, not locked in for decades.*

## Core Design

1. **Self-Describing Envelopes (`Envelope`)**: Every ciphertext is wrapped in a variable-length, versioned envelope (`v`, `alg`, `kid`, `kek_alg`, `wrapped_dek`, `nonce`, `ct`, `aad_hash`) so legacy and modern algorithms coexist without schema changes.
2. **Pluggable Providers (`AlgorithmRegistry`)**: Uniform interfaces for AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`) and DEK wrapping (`kw-aes256-gcm`, `kw-x25519-hkdf`, and post-quantum hybrid `kw-x25519-mlkem768`).
3. **Policy-Driven Lifecycle (`CryptoPolicy`)**: Controls `active`, `allowed`, `deprecated`, and `revoked` states with `sunset_at` deadlines—swapping algorithms is a policy flip, not a code rewrite.
4. **Zero-Downtime Migration (`CryptoEngine` + `BatchMigrator`)**: Supports **lazy upgrade on read** (`decrypt_and_upgrade`) and **background batch re-wrapping** (`migrate_all`) across `InMemoryStore` and `SQLiteStore`.
5. **Upgradable Password Hashing (`UpgradablePasswordHasher`)**: Combines lazy re-hashing on login (`pbkdf2_sha256` -> `scrypt`) with outer AEAD envelope peppering so dormant accounts still benefit from cipher/key rotations.
6. **External KMS Backends (`KMSBackend`, `CompositeKeyBackend`)**: Delegate DEK wrapping to AWS KMS (`AWSKMSAdapter`) or custom remote KMS/Vault clients without exposing KEKs in app memory, and migrate zero-downtime from local keyrings to KMS.
7. **Upgradable Signatures (`UpgradableSigner`)**: Supports `ed25519` and post-quantum `ml-dsa-65` with timestamped countersignatures so historical signatures remain verifiable after legacy algorithms are revoked.
8. **SaaS Control Plane (`control_plane`)**: Multi-tenant FastAPI server distributing Ed25519-signed policy bundles (`SignedPolicyBundle`) and collecting cipher/upgrade telemetry while plaintext and KEKs stay in the customer's VPC.
9. **Scale & Polyglot Primitives**: Compact binary envelopes (`to_compact_bytes`), DEK session caching, cursor-batched resumable migration, `QUARANTINE` + `safe_revoke()`, rotatable `BlindIndex` tokens, and a Dockerized polyglot HTTP `sidecar` (`create_sidecar_app`) with zero vendor lock-in.

## Quickstart

```bash
pip install -e ".[dev]"
pytest
cryptovincibility demo
```

## CLI Operations (SQLite + Policy)

```bash
cryptovincibility init --alg aes-128-gcm --kid kek-v1
cryptovincibility encrypt --id rec-1 --data "hello world"
cryptovincibility inventory
cryptovincibility promote --alg chacha20-poly1305 --kid kek-v2 --kek-alg kw-x25519-mlkem768
cryptovincibility migrate
cryptovincibility revoke --alg aes-128-gcm
cryptovincibility decrypt --id rec-1
cryptovincibility dashboard --port 8765
```

## Example Usage

```python
from cryptovincibility import CryptoEngine, CryptoPolicy, KeyRing

keyring = KeyRing()
keyring.generate_key("kek-v1", kek_alg="kw-aes256-gcm")
keyring.generate_key("kek-v2", kek_alg="kw-x25519-hkdf")

policy = CryptoPolicy(active_alg="aes-256-gcm", active_kid="kek-v1")
engine = CryptoEngine(policy=policy, keyring=keyring)

# Encrypt under current policy
env = engine.encrypt(b"hello crypto-agility", aad=b"user:42")

# Upgrade policy to ChaCha20-Poly1305 + X25519 key wrapping
policy.promote("chacha20-poly1305", new_active_kid="kek-v2", deprecate_previous=True)

# Decrypt old data and transparently receive an upgraded envelope
plaintext, upgraded = engine.decrypt_and_upgrade(env, aad=b"user:42")
```
