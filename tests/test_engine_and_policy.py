from datetime import datetime, timedelta, timezone

import pytest

from cryptovincibility import (
    CryptoEngine,
    CryptoPolicy,
    CryptoPolicyError,
    KeyRing,
    RevokedAlgorithmError,
)


def test_policy_promote_lazy_upgrade_and_revoke() -> None:
    keyring = KeyRing()
    keyring.generate_key("kek-v1", "kw-aes256-gcm")
    keyring.generate_key("kek-v2", "kw-x25519-hkdf")

    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="kek-v1")
    engine = CryptoEngine(policy=policy, keyring=keyring)

    aad = b"tenant:acme"
    env_old = engine.encrypt(b"top-secret", aad=aad)
    assert env_old.alg == "aes-128-gcm"
    assert env_old.kid == "kek-v1"

    # Promote to chacha20-poly1305 + x25519 wrapping
    sunset = datetime.now(timezone.utc) - timedelta(days=1)
    policy.promote(
        "chacha20-poly1305",
        new_active_kid="kek-v2",
        deprecate_previous=True,
        sunset_at=sunset,
    )
    assert "aes-128-gcm" in policy.past_sunset_algorithms()

    # Lazy upgrade on read
    pt, upgraded = engine.decrypt_and_upgrade(env_old, aad=aad)
    assert pt == b"top-secret"
    assert upgraded is not None
    assert upgraded.alg == "chacha20-poly1305"
    assert upgraded.kid == "kek-v2"
    assert upgraded.kek_alg == "kw-x25519-hkdf"

    # Non-deprecated reads return upgraded=None
    pt2, upgraded2 = engine.decrypt_and_upgrade(upgraded, aad=aad)
    assert pt2 == b"top-secret"
    assert upgraded2 is None

    # Revoke old algorithm -> old envelope is blocked, upgraded envelope works
    policy.revoke("aes-128-gcm")
    with pytest.raises(RevokedAlgorithmError):
        engine.decrypt(env_old, aad=aad)

    assert engine.decrypt(upgraded, aad=aad) == b"top-secret"
    assert engine.metrics.revoked_blocks["aes-128-gcm"] == 1


def test_cannot_revoke_active_algorithm() -> None:
    policy = CryptoPolicy(active_alg="aes-256-gcm", active_kid="kek-v1")
    with pytest.raises(CryptoPolicyError):
        policy.revoke("aes-256-gcm")


def test_policy_and_keyring_serialization() -> None:
    keyring = KeyRing()
    keyring.generate_key("k1", "kw-aes256-gcm")
    ring2 = KeyRing.from_json(keyring.to_json())
    assert ring2.get("k1") == keyring.get("k1")

    policy = CryptoPolicy(active_alg="aes-256-gcm", active_kid="k1")
    policy.promote("chacha20-poly1305", deprecate_previous=True)
    policy2 = CryptoPolicy.from_json(policy.to_json())
    assert policy2.active_alg == "chacha20-poly1305"
    assert policy2.needs_upgrade("aes-256-gcm", "k1")
