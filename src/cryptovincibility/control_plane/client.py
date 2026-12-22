"""SDK client for fetching verified policies and reporting telemetry to the Control Plane."""

from __future__ import annotations

import json
import os
import stat
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from ..engine import EngineMetrics
from ..exceptions import CryptoPolicyError
from ..policy import CryptoPolicy
from .signing import SignedPolicyBundle, _b64d


class Transport(Protocol):
    """Minimal HTTP transport protocol (works with urllib or FastAPI TestClient)."""

    def request(
        self, method: str, path: str, headers: dict[str, str], body: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]: ...


class UrllibTransport:
    """Default stdlib HTTP transport for ControlPlaneClient."""

    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request(
        self, method: str, path: str, headers: dict[str, str], body: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req_headers = dict(headers)
        if body is not None:
            req_headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=req_headers, method=method
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))


class ControlPlaneClient:
    """Data-plane SDK client that verifies signed policies and caches them offline."""

    def __init__(
        self,
        api_key: str,
        public_key_bytes: bytes | None = None,
        base_url: str = "http://127.0.0.1:8000",
        transport: Transport | None = None,
        cache_path: str | Path | None = None,
    ) -> None:
        self.api_key = api_key
        self.public_key_bytes = public_key_bytes
        self.transport = transport or UrllibTransport(base_url)
        self.cache_path = Path(cache_path) if cache_path else None
        self._last_seq: int = self._load_cached_seq()

    def _load_cached_seq(self) -> int:
        if self.cache_path is None or not self.cache_path.exists():
            return 0
        try:
            cached = SignedPolicyBundle.from_dict(
                json.loads(self.cache_path.read_text(encoding="utf-8"))
            )
            if self.public_key_bytes is not None:
                cached.verify(self.public_key_bytes)
            return cached.seq
        except Exception:
            return 0

    def _headers(self) -> dict[str, str]:
        return {"X-API-Key": self.api_key}

    def fetch_public_key(self) -> bytes:
        status, data = self.transport.request("GET", "/v1/public-key", headers={})
        if status != 200:
            raise CryptoPolicyError(f"Failed to fetch public key (status {status})")
        self.public_key_bytes = _b64d(data["public_key_b64"])
        return self.public_key_bytes

    def fetch_policy(self, env: str = "prod") -> CryptoPolicy:
        """Fetch, signature-verify, and anti-rollback check the latest policy.

        Falls back to the verified local cache if the Control Plane is unreachable.
        """
        if self.public_key_bytes is None:
            self.fetch_public_key()
        assert self.public_key_bytes is not None

        try:
            status, data = self.transport.request(
                "GET", f"/v1/policies/{env}", headers=self._headers()
            )
            if status != 200:
                raise CryptoPolicyError(f"Control plane returned status {status}: {data}")
            bundle = SignedPolicyBundle.from_dict(data)
            policy = bundle.verify(self.public_key_bytes)
            if bundle.seq < self._last_seq:
                raise CryptoPolicyError(
                    f"Policy rollback detected: seq {bundle.seq} < {self._last_seq}"
                )
            self._last_seq = bundle.seq
            if self.cache_path is not None:
                self.cache_path.write_text(
                    json.dumps(bundle.to_dict(), indent=2) + "\n", encoding="utf-8"
                )
                try:
                    os.chmod(self.cache_path, stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass
            return policy
        except CryptoPolicyError:
            raise
        except Exception:
            if self.cache_path is not None and self.cache_path.exists():
                cached = SignedPolicyBundle.from_dict(
                    json.loads(self.cache_path.read_text(encoding="utf-8"))
                )
                return cached.verify(self.public_key_bytes)
            raise

    def report_telemetry(
        self,
        env: str,
        metrics: EngineMetrics,
        inventory: dict[str, int] | None = None,
    ) -> None:
        payload = {
            "env": env,
            "encrypt_counts": dict(metrics.encrypt_counts),
            "decrypt_counts": dict(metrics.decrypt_counts),
            "upgrade_counts": dict(metrics.upgrade_counts),
            "revoked_blocks": dict(metrics.revoked_blocks),
            "inventory": inventory or {},
        }
        status, data = self.transport.request(
            "POST", "/v1/telemetry", headers=self._headers(), body=payload
        )
        if status not in (200, 202):
            raise CryptoPolicyError(f"Telemetry upload failed (status {status}): {data}")
