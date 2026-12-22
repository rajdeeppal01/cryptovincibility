import http.client
import json
import threading
from pathlib import Path

from cryptovincibility.dashboard import create_dashboard_server


def _req(
    port: int,
    path: str,
    method: str = "GET",
    payload: dict | None = None,
    token: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        if token is not None:
            headers["X-Session-Token"] = token
        if extra_headers:
            headers.update(extra_headers)
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)
    finally:
        conn.close()


def test_dashboard_http_lifecycle_and_csrf_protection(tmp_path: Path) -> None:
    server = create_dashboard_server(
        policy_path=str(tmp_path / "policy.json"),
        keyring_path=str(tmp_path / "keyring.json"),
        db_path=str(tmp_path / "vault.db"),
        host="127.0.0.1",
        port=0,
    )
    port = server.server_address[1]
    token = server.session_token  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/")
        resp = conn.getresponse()
        html = resp.read().decode("utf-8")
        conn.close()
        assert resp.status == 200
        assert "Upgradable Cryptography" in html

        # Missing CSRF token or bad Origin is rejected with 403
        status_no_tok, _ = _req(port, "/api/seed", method="POST", payload={"count": 1})
        assert status_no_tok == 403

        status_bad_origin, _ = _req(
            port,
            "/api/seed",
            method="POST",
            payload={"count": 1},
            token=token,
            extra_headers={"Origin": "https://evil.example"},
        )
        assert status_bad_origin == 403

        status, seeded = _req(port, "/api/seed", method="POST", payload={"count": 3}, token=token)
        assert status == 200
        assert seeded["added"] == 3

        status, promoted = _req(
            port,
            "/api/promote",
            method="POST",
            payload={"alg": "chacha20-poly1305", "kid": "kek-pq", "kek_alg": "kw-x25519-mlkem768"},
            token=token,
        )
        assert status == 200
        assert promoted["active_alg"] == "chacha20-poly1305"

        status, mig = _req(port, "/api/migrate", method="POST", payload={}, token=token)
        assert status == 200
        assert mig["upgraded"] == 3

        status, rev = _req(
            port, "/api/revoke", method="POST", payload={"alg": "aes-128-gcm"}, token=token
        )
        assert status == 200
        assert rev["revoked"] == "aes-128-gcm"

        status_unauth_state, _ = _req(port, "/api/state")
        assert status_unauth_state == 403

        status, state = _req(port, "/api/state", token=token)
        assert status == 200
        assert state["inventory_by_alg"] == {"chacha20-poly1305": 3}
        assert state["policy"]["rules"]["aes-128-gcm"]["status"] == "revoked"
        assert len(state["records"]) == 3
        assert state["records"][0]["wrapped_dek_bytes"] == 1180
        assert state["executive"]["readiness_score"] == 100
        assert state["executive"]["quantum_safe_pct"] == 100
        assert state["executive"]["compliance_status"] == "COMPLIANT & QUANTUM-READY"

        # Executive Audit Report download
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/report", headers={"X-Session-Token": token})
        rep = conn.getresponse()
        rep_text = rep.read().decode("utf-8")
        conn.close()
        assert rep.status == 200
        assert "COMPLIANT & QUANTUM-READY" in rep_text
        assert "3/3 records verified intact" in rep_text

        status, proof = _req(port, "/api/verify", method="POST", payload={}, token=token)
        assert status == 200
        assert proof["verified_count"] == 3
        assert proof["total_records"] == 3
        assert proof["all_upgraded_to_active"] is True
        assert proof["samples"][0]["plaintext"].startswith("sample-secret-")
    finally:
        server.shutdown()
        server.server_close()
