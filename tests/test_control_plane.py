from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from cryptovincibility import (
    CryptoEngine,
    CryptoPolicyError,
    KeyRing,
)
from cryptovincibility.control_plane import (
    ControlPlaneClient,
    SignedPolicyBundle,
    create_control_plane_app,
)


class FastAPITestTransport:
    """Bridges ControlPlaneClient to FastAPI's TestClient."""

    def __init__(self, client: TestClient) -> None:
        self.client = client

    def request(
        self, method: str, path: str, headers: dict[str, str], body: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]:
        resp = self.client.request(method, path, headers=headers, json=body)
        return resp.status_code, resp.json()


class FailingTransport:
    """Simulates a Control Plane outage."""

    def request(
        self, method: str, path: str, headers: dict[str, str], body: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]:
        raise ConnectionError("Control plane unreachable")


def test_control_plane_saas_lifecycle_and_offline_fallback(tmp_path: Path) -> None:
    app = create_control_plane_app(db_path=str(tmp_path / "control_plane.db"))
    tc = TestClient(app)

    # 1. Create tenant requires admin bearer token
    unauth = tc.post(
        "/v1/tenants",
        json={"tenant_id": "acme-corp", "env": "prod", "active_alg": "aes-128-gcm", "active_kid": "kek-1"},
    )
    assert unauth.status_code == 401

    resp = tc.post(
        "/v1/tenants",
        headers={"Authorization": f"Bearer {app.state.admin_token}"},
        json={"tenant_id": "acme-corp", "env": "prod", "active_alg": "aes-128-gcm", "active_kid": "kek-1"},
    )
    assert resp.status_code == 201
    api_key = resp.json()["api_key"]

    # Missing/bad API key rejected
    assert tc.get("/v1/policies/prod").status_code == 401
    assert tc.get("/v1/policies/prod", headers={"X-API-Key": "bad"}).status_code == 401

    # 2. SDK fetches & verifies signed policy (with local cache)
    cache_file = tmp_path / "cached_policy.json"
    sdk = ControlPlaneClient(
        api_key=api_key,
        transport=FastAPITestTransport(tc),
        cache_path=cache_file,
    )
    policy_v1 = sdk.fetch_policy("prod")
    assert policy_v1.active_alg == "aes-128-gcm"
    assert cache_file.exists()

    # Encrypt under policy v1
    keyring = KeyRing()
    keyring.generate_key("kek-1", "kw-aes256-gcm")
    keyring.generate_key("kek-2", "kw-x25519-mlkem768")
    engine = CryptoEngine(policy=policy_v1, keyring=keyring)
    env_old = engine.encrypt(b"customer-ssn", aad=b"user:1")

    # 3. Promote policy on SaaS Control Plane
    prom = tc.put(
        "/v1/policies/prod/promote",
        headers={"X-API-Key": api_key},
        json={"alg": "chacha20-poly1305", "kid": "kek-2", "deprecate_previous": True},
    )
    assert prom.status_code == 200
    assert prom.json()["seq"] == 2

    # Tampered bundle fails Ed25519 verification
    tampered = dict(prom.json())
    tampered["seq"] = 999
    assert sdk.public_key_bytes is not None
    with pytest.raises(CryptoPolicyError):
        SignedPolicyBundle.from_dict(tampered).verify(sdk.public_key_bytes)

    # 4. SDK pulls updated policy, lazily upgrades, and reports telemetry
    policy_v2 = sdk.fetch_policy("prod")
    assert policy_v2.active_alg == "chacha20-poly1305"
    engine.policy = policy_v2

    pt, upgraded = engine.decrypt_and_upgrade(env_old, aad=b"user:1")
    assert pt == b"customer-ssn"
    assert upgraded is not None
    assert upgraded.alg == "chacha20-poly1305"

    sdk.report_telemetry("prod", engine.metrics, inventory={"chacha20-poly1305": 1})
    tel = tc.get("/v1/telemetry/prod", headers={"X-API-Key": api_key}).json()
    assert len(tel["reports"]) == 1
    assert tel["reports"][0]["upgrade_counts"] == {"aes-128-gcm": 1}

    # 5. Simulate Control Plane outage -> SDK falls back to verified local cache
    offline_sdk = ControlPlaneClient(
        api_key=api_key,
        public_key_bytes=sdk.public_key_bytes,
        transport=FailingTransport(),
        cache_path=cache_file,
    )
    cached_policy = offline_sdk.fetch_policy("prod")
    assert cached_policy.active_alg == "chacha20-poly1305"
