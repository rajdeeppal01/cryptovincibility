"""Local web dashboard for inspecting and operating cryptovincibility policies and stores."""

from __future__ import annotations

import base64
import hmac
import json
import secrets
import threading
from collections import Counter
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .engine import CryptoEngine
from .exceptions import CryptovincibilityError
from .keyring import KeyRing
from .migrator import AuditLogger, BatchMigrator, SQLiteStore, StoredRecord
from .policy import CryptoPolicy
from .providers import AlgorithmRegistry

_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>cryptovincibility — Crypto-Agility Dashboard</title>
  <style>
    :root {
      --bg: #0f1115;
      --card: #171a21;
      --border: #262b36;
      --text: #f3f1ec;
      --muted: #9aa3b2;
      --accent: #e6a95c;
      --green: #4ade80;
      --amber: #fbbf24;
      --red: #f87171;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 2rem;
      font-family: Inter, system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    .container { max-width: 980px; margin: 0 auto; }
    h1 {
      font-family: Georgia, "Times New Roman", serif;
      font-weight: 400;
      font-size: 2.4rem;
      margin: 0 0 0.35rem;
    }
    .subtitle { color: var(--muted); margin: 0 0 2rem; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.25rem;
      margin-bottom: 1.25rem;
    }
    .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .value { font-size: 1.35rem; font-weight: 600; margin-top: 0.35rem; }
    .badge {
      display: inline-block;
      padding: 0.2rem 0.55rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      text-transform: uppercase;
    }
    .badge-active { background: rgba(74, 222, 128, 0.15); color: var(--green); }
    .badge-deprecated { background: rgba(251, 191, 36, 0.15); color: var(--amber); }
    .badge-revoked { background: rgba(248, 113, 113, 0.15); color: var(--red); }
    .badge-allowed { background: rgba(154, 163, 178, 0.15); color: var(--muted); }
    table { width: 100%; border-collapse: collapse; margin-top: 0.75rem; }
    th, td { text-align: left; padding: 0.65rem 0.5rem; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; }
    .bar-wrap { background: #0b0d11; border-radius: 6px; height: 10px; overflow: hidden; margin-top: 0.35rem; }
    .bar-fill { background: var(--accent); height: 100%; transition: width 0.25s ease; }
    .actions { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; }
    button, select, input {
      background: #0f1115;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.5rem 0.85rem;
      font-size: 0.9rem;
    }
    button { cursor: pointer; font-weight: 500; }
    button:hover { border-color: var(--accent); }
    button.primary { background: var(--accent); color: #111318; border-color: var(--accent); font-weight: 600; }
    button.danger { color: var(--red); }
    .guide {
      background: linear-gradient(135deg, rgba(230, 169, 92, 0.10), rgba(74, 222, 128, 0.06));
      border: 1px solid rgba(230, 169, 92, 0.35);
      border-radius: 12px;
      padding: 1.25rem;
      margin-bottom: 1.25rem;
    }
    .steps {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 0.75rem;
      margin-top: 0.85rem;
    }
    .step {
      background: rgba(15, 17, 21, 0.75);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.75rem;
      font-size: 0.86rem;
      line-height: 1.4;
    }
    .step.done { border-color: var(--green); }
    .step b { color: var(--accent); display: block; margin-bottom: 0.25rem; }
    .step.done b { color: var(--green); }
    details.help {
      margin-top: 0.75rem;
      color: var(--muted);
      font-size: 0.88rem;
      line-height: 1.5;
    }
    details.help summary { cursor: pointer; color: var(--accent); font-weight: 500; }
    .hint { font-size: 0.78rem; color: var(--muted); margin-top: 0.25rem; }
    #log {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.85rem;
      color: var(--muted);
      white-space: pre-wrap;
      margin-top: 0.75rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <h1>Upgradable Cryptography</h1>
    <p class="subtitle">Swap weakened encryption algorithms like a routine software upgrade—zero downtime, zero data loss.</p>

    <div class="card" id="exec-card" style="border-color: var(--accent);">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.75rem;">
        <div>
          <div class="label" style="color: var(--accent);">Executive Summary (Board &amp; Audit View)</div>
          <div id="exec-status" class="value" style="margin-top:0.35rem;">—</div>
          <div id="exec-subtitle" class="hint">Plain-English compliance &amp; quantum-readiness status for leadership</div>
        </div>
        <button onclick="downloadReport()" style="border-color: var(--accent); color: var(--accent);">Download Executive Audit Report</button>
      </div>
      <div class="grid" style="margin-top:1rem; margin-bottom:0;">
        <div>
          <div class="label">Audit Readiness</div>
          <div class="value" id="exec-readiness">—</div>
        </div>
        <div>
          <div class="label">Quantum-Safe Data</div>
          <div class="value" id="exec-pq">—</div>
        </div>
        <div>
          <div class="label">Records at Risk</div>
          <div class="value" id="exec-risk">0</div>
        </div>
      </div>
    </div>

    <div class="guide">
      <div class="label" style="color: var(--accent);">New here? Try the 4-Step Guided Tour</div>
      <div class="steps">
        <div class="step" id="step-1"><b>1. Seed sample data</b>Click <em>+ Seed 5 Records</em> to encrypt 5 test items using the older <code>aes-128-gcm</code> cipher.</div>
        <div class="step" id="step-2"><b>2. Pick a stronger cipher</b>Select a newer suite (e.g. <code>chacha20-poly1305</code> + <code>kw-x25519-mlkem768</code>) and click <em>Promote Suite</em>.</div>
        <div class="step" id="step-3"><b>3. Upgrade old records</b>Click <em>Batch Migrate Deprecated</em> and watch the table below rewrite every envelope live.</div>
        <div class="step" id="step-4"><b>4. Kill old cipher &amp; prove it</b>Click <em>Revoke</em> on <code>aes-128-gcm</code>, then click <em>✓ Verify &amp; Decrypt All</em> to prove 100% of data survived.</div>
      </div>
      <details class="help">
        <summary>? What do these terms mean? (Plain-English Glossary)</summary>
        <ul style="margin: 0.5rem 0 0 1.2rem; padding: 0;">
          <li><strong>AEAD (e.g. aes-128-gcm, chacha20-poly1305):</strong> The cipher that locks and tamper-proofs your actual data.</li>
          <li><strong>Key ID &amp; KEK Wrap (e.g. kw-x25519-mlkem768):</strong> The master key that protects each record's data key. <code>mlkem768</code> adds post-quantum protection.</li>
          <li><strong>Deprecated vs. Revoked:</strong> <em>Deprecated</em> means "still readable, but schedule for upgrade." <em>Revoked</em> is the kill-switch: blocked completely.</li>
          <li><strong>Wrapped DEK Size:</strong> Notice it jumps from ~40 B to 1,180 B when upgraded to post-quantum hybrid wrapping—proof the bytes on disk changed.</li>
        </ul>
      </details>
    </div>

    <div class="grid">
      <div class="card">
        <div class="label">Active Cipher (AEAD)</div>
        <div class="value" id="active-alg">—</div>
        <div class="hint">Used for all new encryptions</div>
      </div>
      <div class="card">
        <div class="label">Active Master Key ID</div>
        <div class="value" id="active-kid">—</div>
        <div class="hint">Wraps each record's data key</div>
      </div>
      <div class="card">
        <div class="label">Encrypted Records</div>
        <div class="value" id="total-records">0</div>
        <div class="hint">Stored in vault.db</div>
      </div>
    </div>

    <div class="card">
      <div class="label">Operations</div>
      <div class="actions" style="margin-top: 0.75rem;">
        <button onclick="seedRecords()">+ Seed 5 Records</button>
        <button class="primary" onclick="migrateAll()">Batch Migrate Deprecated</button>
        <button onclick="verifyAll()" style="border-color: var(--green); color: var(--green);">✓ Verify &amp; Decrypt All</button>
        <select id="promote-alg" title="New encryption algorithm for future writes"></select>
        <select id="promote-kek" title="Key-wrapping algorithm (choose mlkem768 for post-quantum)"></select>
        <input id="promote-kid" placeholder="New Key ID (optional)" />
        <button onclick="promoteSelected()">Promote Suite</button>
      </div>
      <div id="log">Ready — start with Step 1: click "+ Seed 5 Records".</div>
    </div>

    <div class="card" id="proof-card" style="display:none; border-color: var(--green);">
      <div class="label" style="color: var(--green);">Live Cryptographic Proof</div>
      <div id="proof-summary" class="value" style="font-size:1.1rem; margin-top:0.4rem;"></div>
      <div id="proof-details" style="margin-top:0.6rem; font-family: ui-monospace, monospace; font-size:0.85rem; color: var(--muted);"></div>
    </div>

    <div class="card">
      <div class="label">Stored Cipher Inventory</div>
      <div id="inventory-bars" style="margin-top: 0.75rem;"></div>
    </div>

    <div class="card">
      <div class="label">Live Encrypted Envelopes (vault.db)</div>
      <table>
        <thead>
          <tr><th>ID</th><th>AEAD</th><th>Key ID</th><th>KEK Wrap</th><th>Wrapped DEK</th><th>Ciphertext Preview</th></tr>
        </thead>
        <tbody id="record-rows"></tbody>
      </table>
    </div>

    <div class="card">
      <div class="label">Algorithm Policy Lifecycle</div>
      <table>
        <thead>
          <tr><th>Algorithm</th><th>Status</th><th>Action</th></tr>
        </thead>
        <tbody id="policy-rows"></tbody>
      </table>
    </div>
  </div>

  <script>
    const SESSION_TOKEN = "__SESSION_TOKEN__";

    async function api(path, method = "GET", body = null) {
      const headers = { "Content-Type": "application/json", "X-Session-Token": SESSION_TOKEN };
      const opts = { method, headers };
      if (body !== null) opts.body = JSON.stringify(body);
      const res = await fetch(path, opts);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Request failed");
      return data;
    }

    function setLog(msg) {
      document.getElementById("log").textContent = msg;
    }

    async function refresh() {
      const state = await api("/api/state");
      document.getElementById("active-alg").textContent = state.policy.active_alg;
      document.getElementById("active-kid").textContent = state.policy.active_kid;
      document.getElementById("total-records").textContent = state.total_records;

      if (state.executive) {
        document.getElementById("exec-status").textContent = state.executive.compliance_status;
        document.getElementById("exec-readiness").textContent = state.executive.readiness_score + "%";
        document.getElementById("exec-pq").textContent = state.executive.quantum_safe_pct + "%";
        document.getElementById("exec-risk").textContent = state.executive.at_risk_count;
      }

      const algSelect = document.getElementById("promote-alg");
      if (algSelect.options.length === 0) {
        state.available_aead.forEach(a => algSelect.add(new Option(a, a)));
        if (state.available_aead.includes("chacha20-poly1305")) algSelect.value = "chacha20-poly1305";
      }
      const kekSelect = document.getElementById("promote-kek");
      if (kekSelect.options.length === 0) {
        state.available_kek.forEach(k => kekSelect.add(new Option(k, k)));
        if (state.available_kek.includes("kw-x25519-mlkem768")) kekSelect.value = "kw-x25519-mlkem768";
      }

      // Update guided tour step highlights
      const hasRecords = state.total_records > 0;
      const hasDeprecated = Object.values(state.policy.rules).some(r => r.status === "deprecated");
      const hasRevoked = Object.values(state.policy.rules).some(r => r.status === "revoked");
      const allOnActive = hasRecords && Object.keys(state.inventory_by_alg).length === 1 && state.inventory_by_alg[state.policy.active_alg] === state.total_records;
      document.getElementById("step-1").classList.toggle("done", hasRecords);
      document.getElementById("step-2").classList.toggle("done", hasDeprecated || hasRevoked);
      document.getElementById("step-3").classList.toggle("done", (hasDeprecated || hasRevoked) && allOnActive);
      document.getElementById("step-4").classList.toggle("done", hasRevoked && allOnActive);

      const bars = document.getElementById("inventory-bars");
      bars.textContent = "";
      const entries = Object.entries(state.inventory_by_alg);
      if (entries.length === 0) {
        const empty = document.createElement("span");
        empty.style.color = "var(--muted)";
        empty.textContent = 'No records in store yet. Click "+ Seed 5 Records".';
        bars.appendChild(empty);
      } else {
        for (const [alg, count] of entries) {
          const pct = state.total_records ? Math.round((count / state.total_records) * 100) : 0;
          const wrap = document.createElement("div");
          wrap.style.marginBottom = "0.75rem";
          const row = document.createElement("div");
          row.style.cssText = "display:flex; justify-content:space-between; font-size:0.9rem;";
          const sAlg = document.createElement("span");
          sAlg.textContent = alg;
          const sCnt = document.createElement("span");
          sCnt.textContent = `${count} (${pct}%)`;
          row.append(sAlg, sCnt);
          const barWrap = document.createElement("div");
          barWrap.className = "bar-wrap";
          const barFill = document.createElement("div");
          barFill.className = "bar-fill";
          barFill.style.width = `${pct}%`;
          barWrap.appendChild(barFill);
          wrap.append(row, barWrap);
          bars.appendChild(wrap);
        }
      }

      const rows = document.getElementById("policy-rows");
      rows.textContent = "";
      for (const alg of state.available_aead) {
        const rule = state.policy.rules[alg];
        const status = rule ? rule.status : "allowed";
        const canRevoke = status !== "active" && status !== "revoked";
        const tr = document.createElement("tr");
        const tdAlg = document.createElement("td");
        tdAlg.textContent = alg;
        const tdStatus = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = `badge badge-${status}`;
        badge.textContent = status;
        tdStatus.appendChild(badge);
        const tdAct = document.createElement("td");
        if (canRevoke) {
          const btn = document.createElement("button");
          btn.className = "danger";
          btn.textContent = "Revoke";
          btn.onclick = () => revokeAlg(alg);
          tdAct.appendChild(btn);
        } else {
          tdAct.textContent = "—";
        }
        tr.append(tdAlg, tdStatus, tdAct);
        rows.appendChild(tr);
      }

      const recRows = document.getElementById("record-rows");
      recRows.textContent = "";
      if (!state.records || state.records.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.style.color = "var(--muted)";
        td.textContent = "No envelopes in vault.db yet.";
        tr.appendChild(td);
        recRows.appendChild(tr);
      } else {
        for (const r of state.records) {
          const tr = document.createElement("tr");
          tr.style.cssText = "font-family: ui-monospace, monospace; font-size:0.84rem;";
          for (const val of [r.id, r.alg, r.kid, r.kek_alg, `${r.wrapped_dek_bytes} B`, r.ct_preview]) {
            const td = document.createElement("td");
            td.textContent = String(val);
            if (val === r.ct_preview) td.style.color = "var(--muted)";
            tr.appendChild(td);
          }
          recRows.appendChild(tr);
        }
      }
    }

    async function seedRecords() {
      try {
        const res = await api("/api/seed", "POST", { count: 5 });
        setLog("Seeded " + res.added + " records under " + res.alg + " (" + res.kid + ")");
        await refresh();
      } catch (e) { setLog("Error: " + e.message); }
    }

    async function promoteSelected() {
      try {
        const alg = document.getElementById("promote-alg").value;
        const kek_alg = document.getElementById("promote-kek").value;
        const kid = document.getElementById("promote-kid").value.trim() || ("kek-" + Date.now());
        const res = await api("/api/promote", "POST", { alg, kid, kek_alg });
        setLog("Promoted active suite -> " + res.active_alg + " (" + res.active_kid + ")");
        document.getElementById("promote-kid").value = "";
        await refresh();
      } catch (e) { setLog("Error: " + e.message); }
    }

    async function migrateAll() {
      try {
        const res = await api("/api/migrate", "POST", {});
        setLog("Migrated " + res.upgraded + " of " + res.total_scanned + " records.");
        await refresh();
      } catch (e) { setLog("Error: " + e.message); }
    }

    async function revokeAlg(alg) {
      try {
        await api("/api/revoke", "POST", { alg });
        setLog("Revoked " + alg + " (kill-switch active).");
        await refresh();
      } catch (e) { setLog("Error: " + e.message); }
    }

    async function verifyAll() {
      try {
        const res = await api("/api/verify", "POST", {});
        const card = document.getElementById("proof-card");
        card.style.display = "block";
        card.style.borderColor = res.all_upgraded_to_active ? "var(--green)" : "var(--amber)";
        document.getElementById("proof-summary").textContent =
          `PROVEN: ${res.verified_count}/${res.total_records} records decrypted cleanly` +
          (res.all_upgraded_to_active ? ` (100% on active suite ${res.active_alg})` : ` (${res.non_active_remaining} not yet on ${res.active_alg})`);
        const samples = res.samples.map(s => `${s.id} -> "${s.plaintext}"`).join(" | ");
        document.getElementById("proof-details").textContent =
          `Verified at ${res.verified_at} | Samples: ${samples || "none"}`;
        setLog("Verification complete: " + res.verified_count + "/" + res.total_records + " decrypted.");
      } catch (e) { setLog("Error: " + e.message); }
    }

    async function downloadReport() {
      try {
        const res = await fetch("/api/report", {
          method: "GET",
          headers: { "X-Session-Token": SESSION_TOKEN },
        });
        if (!res.ok) throw new Error("Failed to generate report");
        const text = await res.text();
        const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "cryptovincibility-audit-report.md";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        setLog("Downloaded executive audit report (cryptovincibility-audit-report.md).");
      } catch (e) { setLog("Error: " + e.message); }
    }

    refresh();
  </script>
</body>
</html>
"""


class DashboardController:
    """Thread-safe state and operations controller for the local dashboard."""

    def __init__(self, policy_path: str, keyring_path: str, db_path: str) -> None:
        self.policy_path = Path(policy_path)
        self.keyring_path = Path(keyring_path)
        self.db_path = db_path
        self._lock = threading.Lock()
        self.registry = AlgorithmRegistry.default()
        self.audit_log = AuditLogger(self.policy_path.with_suffix(".audit.jsonl"))
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        if not self.keyring_path.exists() or not self.policy_path.exists():
            keyring = KeyRing()
            keyring.generate_key("kek-v1", kek_alg="kw-aes256-gcm")
            policy = CryptoPolicy(active_alg="aes-128-gcm", active_kid="kek-v1")
            self.keyring_path.write_text(keyring.to_json() + "\n", encoding="utf-8")
            self.policy_path.write_text(policy.to_json() + "\n", encoding="utf-8")

    def _load(self) -> tuple[CryptoPolicy, KeyRing]:
        policy = CryptoPolicy.from_json(self.policy_path.read_text(encoding="utf-8"))
        keyring = KeyRing.from_json(self.keyring_path.read_text(encoding="utf-8"))
        return policy, keyring

    def _save(self, policy: CryptoPolicy, keyring: KeyRing) -> None:
        self.policy_path.write_text(policy.to_json() + "\n", encoding="utf-8")
        self.keyring_path.write_text(keyring.to_json() + "\n", encoding="utf-8")

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            policy, _ = self._load()
            store = SQLiteStore(self.db_path)
            try:
                records = store.iter_records()
            finally:
                store.close()
            by_alg = Counter(r.envelope.alg for r in records)
            by_kek = Counter(r.envelope.kek_alg for r in records)
            record_previews = [
                {
                    "id": r.record_id,
                    "alg": r.envelope.alg,
                    "kid": r.envelope.kid,
                    "kek_alg": r.envelope.kek_alg,
                    "wrapped_dek_bytes": len(r.envelope.wrapped_dek),
                    "ct_preview": base64.urlsafe_b64encode(r.envelope.ciphertext)[:18].decode("ascii") + "...",
                }
                for r in records[:20]
            ]
            total = len(records)
            at_risk = sum(
                1
                for r in records
                if r.envelope.alg == "aes-128-gcm"
                or policy.status_for(r.envelope.alg).value in ("deprecated", "quarantine", "revoked")
            )
            pq_safe = sum(1 for r in records if r.envelope.kek_alg == "kw-x25519-mlkem768")
            readiness_score = round(((total - at_risk) / total) * 100) if total else 100
            pq_pct = round((pq_safe / total) * 100) if total else 0
            if total == 0:
                comp_status = "NO DATA (Seed sample records to test)"
            elif at_risk > 0:
                comp_status = f"ACTION REQUIRED ({at_risk} legacy records at risk)"
            elif pq_pct == 100:
                comp_status = "COMPLIANT & QUANTUM-READY"
            else:
                comp_status = "COMPLIANT (CLASSICAL)"

            return {
                "policy": json.loads(policy.to_json()),
                "inventory_by_alg": dict(by_alg),
                "inventory_by_kek": dict(by_kek),
                "total_records": total,
                "records": record_previews,
                "available_aead": self.registry.aead_algorithms,
                "available_kek": self.registry.key_wrap_algorithms,
                "executive": {
                    "readiness_score": readiness_score,
                    "quantum_safe_count": pq_safe,
                    "quantum_safe_pct": pq_pct,
                    "at_risk_count": at_risk,
                    "compliance_status": comp_status,
                },
            }

    def seed(self, count: int = 5) -> dict[str, Any]:
        if count < 1 or count > 100:
            raise ValueError("Seed count must be between 1 and 100")
        with self._lock:
            policy, keyring = self._load()
            engine = CryptoEngine(policy=policy, keyring=keyring, registry=self.registry)
            store = SQLiteStore(self.db_path)
            try:
                existing = len(store.iter_records())
                for idx in range(existing, existing + count):
                    rec_id = f"rec-{idx}"
                    aad = rec_id.encode("utf-8")
                    env = engine.encrypt(f"sample-secret-{idx}".encode("utf-8"), aad=aad)
                    store.save_record(StoredRecord(record_id=rec_id, envelope=env, aad=aad))
            finally:
                store.close()
            return {"added": count, "alg": policy.active_alg, "kid": policy.active_kid}

    def promote(self, alg: str, kid: str | None, kek_alg: str) -> dict[str, Any]:
        with self._lock:
            policy, keyring = self._load()
            if kid and kid not in keyring.key_ids:
                keyring.generate_key(kid, kek_alg=kek_alg)
            policy.promote(new_active_alg=alg, new_active_kid=kid, deprecate_previous=True)
            self._save(policy, keyring)
            self.audit_log.record(
                "policy_promote", {"active_alg": policy.active_alg, "active_kid": policy.active_kid}
            )
            return {"active_alg": policy.active_alg, "active_kid": policy.active_kid}

    def migrate(self) -> dict[str, Any]:
        with self._lock:
            policy, keyring = self._load()
            engine = CryptoEngine(policy=policy, keyring=keyring, registry=self.registry)
            store = SQLiteStore(self.db_path)
            try:
                report = BatchMigrator(
                    engine=engine, store=store, audit_log=self.audit_log
                ).migrate_all()
            finally:
                store.close()
            return {
                "total_scanned": report.total_scanned,
                "upgraded": report.upgraded,
                "skipped": report.skipped,
                "before": report.by_algorithm_before,
                "after": report.by_algorithm_after,
            }

    def revoke(self, alg: str) -> dict[str, Any]:
        with self._lock:
            policy, keyring = self._load()
            policy.revoke(alg)
            self._save(policy, keyring)
            self.audit_log.record("policy_revoke", {"revoked_alg": alg})
            return {"revoked": alg}

    def verify_all(self) -> dict[str, Any]:
        with self._lock:
            policy, keyring = self._load()
            engine = CryptoEngine(policy=policy, keyring=keyring, registry=self.registry)
            store = SQLiteStore(self.db_path)
            try:
                records = store.iter_records()
            finally:
                store.close()

            verified = 0
            non_active = 0
            samples: list[dict[str, str]] = []
            for rec in records:
                pt = engine.decrypt(rec.envelope, aad=rec.aad)
                verified += 1
                if rec.envelope.alg != policy.active_alg or rec.envelope.kid != policy.active_kid:
                    non_active += 1
                if len(samples) < 3:
                    samples.append({"id": rec.record_id, "plaintext": pt.decode("utf-8", errors="replace")})

            return {
                "verified_count": verified,
                "total_records": len(records),
                "active_alg": policy.active_alg,
                "active_kid": policy.active_kid,
                "non_active_remaining": non_active,
                "all_upgraded_to_active": len(records) > 0 and non_active == 0,
                "samples": samples,
                "verified_at": datetime.now(timezone.utc).isoformat(),
            }

    def generate_audit_report(self) -> str:
        """Generate a plain-English executive compliance & readiness report."""
        state = self.get_state()
        proof = self.verify_all()
        ex = state["executive"]
        return "\n".join(
            [
                "# Executive Cryptography & Compliance Report",
                "",
                f"- **Generated (UTC):** {proof['verified_at']}",
                f"- **Overall Status:** {ex['compliance_status']}",
                f"- **Audit Readiness Score:** {ex['readiness_score']}%",
                f"- **Quantum-Safe Coverage:** {ex['quantum_safe_pct']}% ({ex['quantum_safe_count']}/{state['total_records']} records)",
                f"- **Records at Risk (Legacy/Deprecated):** {ex['at_risk_count']}",
                f"- **Decryption Verification:** {proof['verified_count']}/{proof['total_records']} records verified intact",
                "",
                "## Active Protection Policy",
                f"- **Active Data Cipher:** `{state['policy']['active_alg']}`",
                f"- **Active Master Key ID:** `{state['policy']['active_kid']}`",
                "",
                "## Cipher Distribution",
                *[f"- `{alg}`: {cnt} records" for alg, cnt in state["inventory_by_alg"].items()],
                "",
            ]
        )


def create_dashboard_server(
    policy_path: str = "policy.json",
    keyring_path: str = "keyring.json",
    db_path: str = "vault.db",
    host: str = "127.0.0.1",
    port: int = 8765,
    session_token: str | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer with CSRF & Host/Origin checks."""
    controller = DashboardController(policy_path, keyring_path, db_path)
    resolved_token = session_token or secrets.token_urlsafe(24)
    rendered_html = _DASHBOARD_HTML.replace("__SESSION_TOKEN__", resolved_token)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _is_valid_host_and_origin(self) -> bool:
            host_hdr = (self.headers.get("Host") or "").split(":")[0]
            if host_hdr and host_hdr not in ("127.0.0.1", "localhost"):
                return False
            origin = self.headers.get("Origin")
            if origin and not (
                origin.startswith("http://127.0.0.1:")
                or origin.startswith("http://localhost:")
                or origin in ("http://127.0.0.1", "http://localhost")
            ):
                return False
            return True

        def _send_security_headers(self) -> None:
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'",
            )

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            length = int(raw_len)
            if length < 0 or length > 65_536:
                raise ValueError("Request body too large or invalid Content-Length")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            if not self._is_valid_host_and_origin():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host or Origin"})
                return
            if self.path == "/":
                body = rendered_html.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/state":
                token = self.headers.get("X-Session-Token") or ""
                if not hmac.compare_digest(token, resolved_token):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing or invalid X-Session-Token"})
                    return
                self._send_json(HTTPStatus.OK, controller.get_state())
            elif self.path == "/api/report":
                token = self.headers.get("X-Session-Token") or ""
                if not hmac.compare_digest(token, resolved_token):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing or invalid X-Session-Token"})
                    return
                report_md = controller.generate_audit_report().encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/markdown; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="cryptovincibility-audit-report.md"')
                self.send_header("Content-Length", str(len(report_md)))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(report_md)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                data = self._read_json()
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if not self._is_valid_host_and_origin():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host or Origin"})
                return
            token = self.headers.get("X-Session-Token") or ""
            if not hmac.compare_digest(token, resolved_token):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing or invalid X-Session-Token"})
                return
            try:
                if self.path == "/api/seed":
                    self._send_json(HTTPStatus.OK, controller.seed(int(data.get("count", 5))))
                elif self.path == "/api/promote":
                    self._send_json(
                        HTTPStatus.OK,
                        controller.promote(
                            alg=str(data["alg"]),
                            kid=data.get("kid"),
                            kek_alg=str(data.get("kek_alg", "kw-x25519-mlkem768")),
                        ),
                    )
                elif self.path == "/api/migrate":
                    self._send_json(HTTPStatus.OK, controller.migrate())
                elif self.path == "/api/revoke":
                    self._send_json(HTTPStatus.OK, controller.revoke(str(data["alg"])))
                elif self.path == "/api/verify":
                    self._send_json(HTTPStatus.OK, controller.verify_all())
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except (CryptovincibilityError, KeyError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    server = ThreadingHTTPServer((host, port), Handler)
    server.session_token = resolved_token  # type: ignore[attr-defined]
    return server
