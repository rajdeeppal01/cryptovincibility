from cryptovincibility import CryptoEngine, CryptoPolicy, KeyRing, UpgradablePasswordHasher


def test_password_lazy_rehash_and_outer_envelope_upgrade() -> None:
    keyring = KeyRing()
    keyring.generate_key("kek-v1", "kw-aes256-gcm")
    keyring.generate_key("kek-v2", "kw-x25519-hkdf")

    policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="kek-v1")
    engine = CryptoEngine(policy=policy, keyring=keyring)

    legacy_hasher = UpgradablePasswordHasher(engine, preferred_scheme="pbkdf2_sha256")
    stored = legacy_hasher.hash_password("correct-horse-battery-staple", user_id="u-1")
    assert stored.alg == "aes-128-gcm"

    # Upgrade both outer AEAD and inner password hashing scheme
    policy.promote("chacha20-poly1305", new_active_kid="kek-v2", deprecate_previous=True)
    modern_hasher = UpgradablePasswordHasher(engine, preferred_scheme="scrypt")

    # Wrong password returns (False, None)
    ok_bad, upgraded_bad = modern_hasher.verify_and_upgrade("wrong", "u-1", stored)
    assert not ok_bad
    assert upgraded_bad is None

    # Correct password verifies and upgrades both outer AEAD and inner scrypt hash
    ok, upgraded = modern_hasher.verify_and_upgrade(
        "correct-horse-battery-staple", "u-1", stored
    )
    assert ok
    assert upgraded is not None
    assert upgraded.alg == "chacha20-poly1305"
    assert upgraded.kid == "kek-v2"

    # Subsequent login with upgraded envelope needs no further upgrade
    ok2, upgraded2 = modern_hasher.verify_and_upgrade(
        "correct-horse-battery-staple", "u-1", upgraded
    )
    assert ok2
    assert upgraded2 is None
