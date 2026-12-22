"""Polyglot HTTP sidecar for non-Python services (Go, Node, Java, Rust)."""

from __future__ import annotations

import base64
import binascii
import hmac
from typing import Any

from cryptography.exceptions import InvalidTag
from fastapi import Depends, FastAPI, Header, HTTPException, Response, status
from pydantic import BaseModel, Field

from .blind_index import BlindIndex
from .engine import CryptoEngine
from .envelope import Envelope
from .exceptions import CryptovincibilityError


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


class EncryptRequest(BaseModel):
    plaintext_b64: str = Field(..., max_length=10_000_000)
    aad_b64: str = Field("", max_length=65_536)
    compact: bool = False


class DecryptRequest(BaseModel):
    envelope_json: str | None = Field(None, max_length=10_000_000)
    envelope_compact_b64: str | None = Field(None, max_length=10_000_000)
    aad_b64: str = Field("", max_length=65_536)


class BlindIndexRequest(BaseModel):
    value: str = Field(..., max_length=4_096)
    case_insensitive: bool = True


def create_sidecar_app(
    engine: CryptoEngine,
    blind_index: BlindIndex | None = None,
    auth_token: str | None = None,
) -> FastAPI:
    """Create a localhost/VPC HTTP sidecar exposing CryptoEngine to any language."""
    app = FastAPI(title="cryptovincibility Polyglot Sidecar", version="0.1.0")

    def require_auth(authorization: str | None = Header(default=None)) -> None:
        if auth_token is None:
            return
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token"
            )
        token = authorization.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(token, auth_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Invalid bearer token"
            )

    @app.get("/v1/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "active_alg": engine.policy.active_alg,
            "active_kid": engine.policy.active_kid,
        }

    @app.get("/metrics")
    def prometheus_metrics() -> Response:
        lines: list[str] = []
        m = engine.metrics
        for metric_name, counter in (
            ("cryptovincibility_encrypt_total", m.encrypt_counts),
            ("cryptovincibility_decrypt_total", m.decrypt_counts),
            ("cryptovincibility_upgrade_total", m.upgrade_counts),
            ("cryptovincibility_quarantine_hits_total", m.quarantine_hits),
            ("cryptovincibility_revoked_blocks_total", m.revoked_blocks),
        ):
            lines.append(f"# TYPE {metric_name} counter")
            for alg, val in sorted(counter.items()):
                lines.append(f'{metric_name}{{alg="{alg}"}} {val}')
        lines.append("# TYPE cryptovincibility_dek_cache_hits_total counter")
        lines.append(f"cryptovincibility_dek_cache_hits_total {m.dek_cache_hits}")
        lines.append("# TYPE cryptovincibility_dek_cache_misses_total counter")
        lines.append(f"cryptovincibility_dek_cache_misses_total {m.dek_cache_misses}")
        return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    @app.post("/v1/encrypt")
    def encrypt(req: EncryptRequest, _auth: None = Depends(require_auth)) -> dict[str, Any]:
        try:
            pt = _b64d(req.plaintext_b64)
            aad = _b64d(req.aad_b64) if req.aad_b64 else b""
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid base64 payload") from exc
        env = engine.encrypt(pt, aad=aad)
        if req.compact:
            return {"envelope_compact_b64": _b64e(env.to_compact_bytes()), "alg": env.alg, "kid": env.kid}
        return {"envelope_json": env.to_json(), "alg": env.alg, "kid": env.kid}

    def _parse_envelope(req: DecryptRequest) -> Envelope:
        if req.envelope_compact_b64:
            return Envelope.from_compact_bytes(_b64d(req.envelope_compact_b64))
        if req.envelope_json:
            return Envelope.from_json(req.envelope_json)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide `envelope_json` or `envelope_compact_b64`",
        )

    @app.post("/v1/decrypt")
    def decrypt(req: DecryptRequest, _auth: None = Depends(require_auth)) -> dict[str, str]:
        try:
            env = _parse_envelope(req)
            aad = _b64d(req.aad_b64) if req.aad_b64 else b""
            pt = engine.decrypt(env, aad=aad)
            return {"plaintext_b64": _b64e(pt)}
        except (CryptovincibilityError, InvalidTag, binascii.Error, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Decryption or envelope validation failed",
            ) from exc

    @app.post("/v1/decrypt-and-upgrade")
    def decrypt_and_upgrade(
        req: DecryptRequest, _auth: None = Depends(require_auth)
    ) -> dict[str, Any]:
        try:
            env = _parse_envelope(req)
            aad = _b64d(req.aad_b64) if req.aad_b64 else b""
            pt, upgraded = engine.decrypt_and_upgrade(env, aad=aad)
            return {
                "plaintext_b64": _b64e(pt),
                "upgraded": upgraded is not None,
                "upgraded_envelope_json": upgraded.to_json() if upgraded else None,
            }
        except (CryptovincibilityError, InvalidTag, binascii.Error, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Decryption or envelope validation failed",
            ) from exc

    @app.post("/v1/blind-index")
    def compute_blind_index(
        req: BlindIndexRequest, _auth: None = Depends(require_auth)
    ) -> dict[str, Any]:
        if blind_index is None:
            raise HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail="BlindIndex not configured")
        return {
            "token": blind_index.compute(req.value, case_insensitive=req.case_insensitive),
            "lookup_tokens": blind_index.lookup_tokens(req.value, case_insensitive=req.case_insensitive),
        }

    return app
