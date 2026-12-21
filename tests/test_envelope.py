import pytest

from cryptovincibility.envelope import ENVELOPE_VERSION, Envelope
from cryptovincibility.exceptions import EnvelopeError


def test_envelope_json_and_bytes_roundtrip() -> None:
    env = Envelope(
        v=ENVELOPE_VERSION,
        alg="aes-256-gcm",
        kid="kek-v1",
        kek_alg="kw-aes256-gcm",
        wrapped_dek=b"wrapped-key-bytes",
        nonce=b"123456789012",
        ciphertext=b"secret-bytes",
        aad_hash="abc123",
    )

    raw_json = env.to_json()
    parsed = Envelope.from_json(raw_json)
    assert parsed == env

    raw_bytes = env.to_bytes()
    parsed_bytes = Envelope.from_bytes(raw_bytes)
    assert parsed_bytes == env


def test_envelope_rejects_bad_version_or_missing_field() -> None:
    with pytest.raises(EnvelopeError):
        Envelope.from_json('{"v": 99, "alg": "a", "kid": "k", "kek_alg": "kw", "wrapped_dek": "AA", "nonce": "AA", "ct": "AA"}')

    with pytest.raises(EnvelopeError):
        Envelope.from_json('{"v": 1, "alg": "a"}')

    with pytest.raises(EnvelopeError):
        Envelope.from_json("not-json")
