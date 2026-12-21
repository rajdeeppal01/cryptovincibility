import pytest

from cryptovincibility import (
    CryptoPolicy,
    RevokedAlgorithmError,
    SignatureEnvelope,
    SignatureKeyStore,
    UpgradableSigner,
)


def test_ed25519_to_mldsa65_countersign_survives_revocation() -> None:
    keystore = SignatureKeyStore()
    signer = UpgradableSigner(keystore)
    signer.generate_key("sig-ed25519-v1", "ed25519")
    signer.generate_key("sig-mldsa65-v2", "ml-dsa-65")

    payload = b"contract-terms-v1"
    sig_env = signer.sign(payload, kid="sig-ed25519-v1")
    assert sig_env.alg == "ed25519"
    assert signer.verify(payload, sig_env)

    # Countersign with post-quantum ML-DSA-65 before ed25519 is retired
    upgraded_sig = signer.countersign(payload, sig_env, new_kid="sig-mldsa65-v2")
    roundtrip = SignatureEnvelope.from_json(upgraded_sig.to_json())
    assert len(roundtrip.countersignatures) == 1
    assert roundtrip.countersignatures[0].alg == "ml-dsa-65"

    # Revoke ed25519 in policy
    policy = CryptoPolicy(active_alg="ml-dsa-65", active_kid="sig-mldsa65-v2")
    policy.revoke("ed25519")

    # Bare ed25519 signature is blocked
    with pytest.raises(RevokedAlgorithmError):
        signer.verify(payload, sig_env, policy=policy)

    # Countersigned envelope still verifies under ML-DSA-65
    assert signer.verify(payload, roundtrip, policy=policy)

    # Tampered payload fails verification
    assert not signer.verify(b"tampered-contract", roundtrip, policy=policy)
