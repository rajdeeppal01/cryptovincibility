"""Multi-tenant SaaS Control Plane API (FastAPI + SQLite)."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel

from ..exceptions import CryptoPolicyError
from ..policy import CryptoPolicy
from ..providers import AlgorithmRegistry
from .signing import _b64e, sign_policy_bundle


def _hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


class CreateTenantRequest(BaseModel):
    tenant_id: str
    env: str = "prod"
    active_alg: str = "aes-256-gcm"
    active_kid: str = "kek-v1"


class PromotePolicyRequest(BaseModel):
    alg: str
    kid: str | None = None
    deprecate_previous: bool = True


class RevokePolicyRequest(BaseModel):
    alg: str


class TelemetryReportRequest(BaseModel):
    env: str
    encrypt_counts: dict[str, int] = {}
    decrypt_counts: dict[str, int] = {}
    upgrade_counts: dict[str, int] = {}
    revoked_blocks: dict[str, int] = {}
    inventory: dict[str, int] = {}


class ControlPlaneStore:
    """SQLite persistence for multi-tenant policies, API keys, and telemetry."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                api_key_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS policies (
                tenant_id TEXT NOT NULL,
                env TEXT NOT NULL,
                seq INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, env)
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS telemetry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                env TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                reported_at TEXT NOT NULL
            )
            """
        )
        self.conn.commit()

    def create_tenant(
        self, tenant_id: str, env: str, active_alg: str, active_kid: str
    ) -> str:
        with self._lock:
            existing = self.conn.execute(
                "SELECT 1 FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            if existing:
                raise ValueError(f"Tenant '{tenant_id}' already exists")

            api_key = f"cv_{secrets.token_urlsafe(24)}"
            now = datetime.now(timezone.utc).isoformat()
            policy = CryptoPolicy(active_alg=active_alg, active_kid=active_kid)

            self.conn.execute(
                "INSERT INTO tenants (tenant_id, api_key_hash, created_at) VALUES (?, ?, ?)",
                (tenant_id, _hash_api_key(api_key), now),
            )
            self.conn.execute(
                "INSERT INTO policies (tenant_id, env, seq, policy_json, updated_at) VALUES (?, ?, ?, ?, ?)",
                (tenant_id, env, 1, policy.to_json(), now),
            )
            self.conn.commit()
            return api_key

    def authenticate(self, api_key: str) -> str | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT tenant_id FROM tenants WHERE api_key_hash = ?",
                (_hash_api_key(api_key),),
            ).fetchone()
            return str(row[0]) if row else None

    def get_policy(self, tenant_id: str, env: str) -> tuple[int, CryptoPolicy] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT seq, policy_json FROM policies WHERE tenant_id = ? AND env = ?",
                (tenant_id, env),
            ).fetchone()
            if not row:
                return None
            return int(row[0]), CryptoPolicy.from_json(str(row[1]))

    def mutate_policy_atomic(
        self, tenant_id: str, env: str, mutator: Any
    ) -> tuple[int, CryptoPolicy] | None:
        """Atomically load, mutate, and increment `seq` under the store lock."""
        with self._lock:
            row = self.conn.execute(
                "SELECT seq, policy_json FROM policies WHERE tenant_id = ? AND env = ?",
                (tenant_id, env),
            ).fetchone()
            if not row:
                return None
            seq = int(row[0]) + 1
            policy = CryptoPolicy.from_json(str(row[1]))
            mutator(policy)
            now = datetime.now(timezone.utc).isoformat()
            self.conn.execute(
                "UPDATE policies SET seq = ?, policy_json = ?, updated_at = ? WHERE tenant_id = ? AND env = ?",
                (seq, policy.to_json(), now, tenant_id, env),
            )
            self.conn.commit()
            return seq, policy

    def record_telemetry(self, tenant_id: str, env: str, payload: dict[str, Any]) -> None:
        with self._lock:
            now = datetime.now(timezone.utc).isoformat()
            self.conn.execute(
                "INSERT INTO telemetry (tenant_id, env, payload_json, reported_at) VALUES (?, ?, ?, ?)",
                (tenant_id, env, json.dumps(payload), now),
            )
            self.conn.commit()

    def get_telemetry(self, tenant_id: str, env: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT payload_json, reported_at FROM telemetry WHERE tenant_id = ? AND env = ? ORDER BY id DESC LIMIT 50",
                (tenant_id, env),
            ).fetchall()
            return [
                {"reported_at": str(row[1]), **json.loads(str(row[0]))}
                for row in rows
            ]

    def close(self) -> None:
        self.conn.close()


def create_control_plane_app(
    db_path: str = ":memory:",
    signing_key: ed25519.Ed25519PrivateKey | None = None,
    admin_token: str | None = None,
) -> FastAPI:
    """Create the FastAPI SaaS Control Plane application."""
    app = FastAPI(title="cryptovincibility Control Plane", version="0.1.0")
    store = ControlPlaneStore(db_path=db_path)
    priv_key = signing_key or ed25519.Ed25519PrivateKey.generate()
    pub_bytes = priv_key.public_key().public_bytes_raw()
    resolved_admin_token = admin_token or f"cv_admin_{secrets.token_urlsafe(24)}"
    app.state.admin_token = resolved_admin_token

    def require_admin(authorization: str | None = Header(default=None)) -> None:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing admin bearer token"
            )
        token = authorization.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(token, resolved_admin_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Invalid admin bearer token"
            )

    def require_tenant(x_api_key: str | None = Header(default=None)) -> str:
        if not x_api_key:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing X-API-Key")
        tenant_id = store.authenticate(x_api_key)
        if tenant_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
        return tenant_id

    @app.get("/v1/public-key")
    def get_public_key() -> dict[str, str]:
        return {"alg": "ed25519", "public_key_b64": _b64e(pub_bytes)}

    @app.post("/v1/tenants", status_code=status.HTTP_201_CREATED)
    def create_tenant(
        req: CreateTenantRequest, _admin: None = Depends(require_admin)
    ) -> dict[str, str]:
        allowed_algs = AlgorithmRegistry.default().aead_algorithms
        if req.active_alg not in allowed_algs:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown algorithm '{req.active_alg}'. Allowed: {allowed_algs}",
            )
        try:
            api_key = store.create_tenant(
                tenant_id=req.tenant_id,
                env=req.env,
                active_alg=req.active_alg,
                active_kid=req.active_kid,
            )
        except (ValueError, CryptoPolicyError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return {"tenant_id": req.tenant_id, "env": req.env, "api_key": api_key}

    @app.get("/v1/policies/{env}")
    def get_signed_policy(env: str, tenant_id: str = Depends(require_tenant)) -> dict[str, Any]:
        found = store.get_policy(tenant_id, env)
        if found is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
        seq, policy = found
        bundle = sign_policy_bundle(tenant_id, env, seq, policy, priv_key)
        return bundle.to_dict()

    @app.put("/v1/policies/{env}/promote")
    def promote_policy(
        env: str, req: PromotePolicyRequest, tenant_id: str = Depends(require_tenant)
    ) -> dict[str, Any]:
        allowed_algs = AlgorithmRegistry.default().aead_algorithms
        if req.alg not in allowed_algs:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown algorithm '{req.alg}'. Allowed: {allowed_algs}",
            )
        try:
            updated = store.mutate_policy_atomic(
                tenant_id,
                env,
                lambda p: p.promote(
                    new_active_alg=req.alg,
                    new_active_kid=req.kid,
                    deprecate_previous=req.deprecate_previous,
                ),
            )
        except CryptoPolicyError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
        new_seq, policy = updated
        return sign_policy_bundle(tenant_id, env, new_seq, policy, priv_key).to_dict()

    @app.put("/v1/policies/{env}/revoke")
    def revoke_algorithm(
        env: str, req: RevokePolicyRequest, tenant_id: str = Depends(require_tenant)
    ) -> dict[str, Any]:
        try:
            updated = store.mutate_policy_atomic(
                tenant_id, env, lambda p: p.revoke(req.alg)
            )
        except CryptoPolicyError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
        new_seq, policy = updated
        return sign_policy_bundle(tenant_id, env, new_seq, policy, priv_key).to_dict()

    @app.post("/v1/telemetry", status_code=status.HTTP_202_ACCEPTED)
    def post_telemetry(
        req: TelemetryReportRequest, tenant_id: str = Depends(require_tenant)
    ) -> dict[str, str]:
        store.record_telemetry(tenant_id, req.env, req.model_dump(exclude={"env"}))
        return {"status": "accepted"}

    @app.get("/v1/telemetry/{env}")
    def get_telemetry(env: str, tenant_id: str = Depends(require_tenant)) -> dict[str, Any]:
        reports = store.get_telemetry(tenant_id, env)
        return {"tenant_id": tenant_id, "env": env, "reports": reports}

    return app
