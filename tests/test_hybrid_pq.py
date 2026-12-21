import pytest
from cryptography.exceptions import InvalidTag

from cryptovincibility import CryptoEngine, CryptoPolicy, KeyRing


def test_hybrid_x25519_mlkem768_encrypt_decrypt_and_upgrade() -> None:
    keyring = KeyRing()
    keyring.generate_key("kek-classical", "kw-aes256-gcm")
    pq_rec = keyring.generate_key("kek-pq-hybrid", "kw-x25519-mlkem768")
    assert len(pq_rec.key_bytes) == 96

    policy = CryptoPolicy(active_alg="aes-256-gcm", active_kid="kek-classical")
    engine = CryptoEngine(policy=policy, keyring=keyring)

    aad = b"record:pq-1"
    env_classical = engine.encrypt(b"long-lived-secret", aad=aad)

    # Upgrade to hybrid post-quantum key wrapping + ChaCha20-Poly1305
    policy.promote("chacha20-poly1305", new_active_kid="kek-pq-hybrid", deprecate_previous=True)
    pt, upgraded = engine.decrypt_and_upgrade(env_classical, aad=aad)

    assert pt == b"long-lived-secret"
    assert upgraded is not None
    assert upgraded.alg == "chacha20-poly1305"
    assert upgraded.kid == "kek-pq-hybrid"
    assert upgraded.kek_alg == "kw-x25519-mlkem768"
    # 32 (X25519 ephem) + 1088 (ML-KEM-768 ct) + 12 (nonce) + 32 (DEK) + 16 (tag) = 1180
    assert len(upgraded.wrapped_dek) == 1180

    assert engine.decrypt(upgraded, aad=aad) == b"long-lived-secret"

    with pytest.raises(InvalidTag):
        engine.decrypt(upgraded, aad=b"wrong-aad")
