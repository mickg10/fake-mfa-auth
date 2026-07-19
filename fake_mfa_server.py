#!/usr/bin/env python3
"""
fake-mfa-auth --- a test harness for MFA-protected flows. NOT FOR PRODUCTION USE.

A single-page TOTP (MFA) key vault that stores multiple authenticator secrets in
a local SQLite database and, when given the master password, un-hides ALL of
them at once (secret + live 6-digit code) with copy-to-clipboard buttons. The
point is to have valid second-factor codes on tap while testing or automating
against systems that require MFA.

To make that convenient it makes tradeoffs you would never make for real
accounts: seeds live in plaintext and one password reveals every one of them.
That is fine for throwaway test seeds and is why it is called "fake" and marked
NOT FOR PRODUCTION --- use it with test seeds, never with credentials you care
about, and do not deploy it as real infrastructure.

Stdlib only. No runtime dependencies. Served on both "/" and "/mfa".

Configuration comes from command-line flags, falling back to environment
variables, falling back to defaults (flag > env > default):

    --password / MFA_PASSWORD   master password (un-hide/delete/export/import)  default: "changeme"
    --host     / MFA_HOST       bind address                                    default: 127.0.0.1
    --port     / MFA_PORT       bind port                                       default: 8000
    --db       / MFA_DB         sqlite file path                                default: /var/lib/mfa_vault.db
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import struct
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = os.environ.get("MFA_DB", "/var/lib/mfa_vault.db")
PASSWORD = os.environ.get("MFA_PASSWORD", "changeme")
HOST = os.environ.get("MFA_HOST", "127.0.0.1")
PORT = int(os.environ.get("MFA_PORT", "8000"))


def _norm_base(b):
    """Normalize a mount prefix: '' | '/mfa' (leading slash, no trailing)."""
    b = (b or "").strip().rstrip("/")
    if b and not b.startswith("/"):
        b = "/" + b
    return b


BASE_PATH = _norm_base(os.environ.get("MFA_BASE_PATH", ""))


# --------------------------------------------------------------------------- #
# database
# --------------------------------------------------------------------------- #
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    parent = os.path.dirname(DB_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS keys(
                   id         INTEGER PRIMARY KEY AUTOINCREMENT,
                   label      TEXT NOT NULL,
                   secret     TEXT NOT NULL,
                   created_at TEXT NOT NULL
               )"""
        )


# --------------------------------------------------------------------------- #
# TOTP (RFC 6238) --- also computed client-side; kept here as a fallback
# --------------------------------------------------------------------------- #
def normalize_secret(raw):
    s = raw.strip().replace(" ", "").replace("-", "").upper().rstrip("=")
    return s + "=" * ((-len(s)) % 8)


def is_valid_secret(raw):
    if not raw or not raw.strip():
        return False
    try:
        base64.b32decode(normalize_secret(raw), casefold=True)
        return True
    except Exception:
        return False


def totp_now(secret, step=30, digits=6):
    key = base64.b32decode(normalize_secret(secret), casefold=True)
    counter = int(time.time() // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def password_disabled():
    """Open / no-password mode: the gate is off and the vault un-hides by default.
    Triggered when the password is empty or the sentinel 'nopassword'."""
    return (not PASSWORD) or PASSWORD.strip().lower() == "nopassword"


def check_password(pw):
    if password_disabled():
        return True
    return hmac.compare_digest(str(pw or ""), PASSWORD)


# --------------------------------------------------------------------------- #
# HTTP handler
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "FakeMFAAuth/0.0"

    def log_message(self, fmt, *args):
        print("  %s - %s" % (self.address_string(), fmt % args))

    # -- helpers ---------------------------------------------------------- #
    def _json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, text):
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return {}

    def _path(self):
        p = self.path.split("?", 1)[0]
        if BASE_PATH and (p == BASE_PATH or p.startswith(BASE_PATH + "/")):
            p = p[len(BASE_PATH):] or "/"
        return p

    # -- routes ----------------------------------------------------------- #
    def do_GET(self):
        path = self._path()
        if path in ("/", "/mfa", "/mfa/"):
            return self._html(PAGE.replace("__MFA_BASE__", BASE_PATH)
                                  .replace("__MFA_OPEN__", "true" if password_disabled() else "false"))
        if path == "/api/keys":
            with db() as conn:
                rows = conn.execute(
                    "SELECT id, label, created_at FROM keys ORDER BY label COLLATE NOCASE"
                ).fetchall()
            return self._json({"keys": [dict(r) for r in rows]})
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        path = self._path()
        if path == "/api/keys":
            return self._add_key()
        if path == "/api/reveal":
            return self._reveal()
        if path == "/api/export":
            return self._export()
        if path == "/api/import":
            return self._import()
        if path.startswith("/api/keys/") and path.endswith("/delete"):
            return self._delete_key(path)
        return self._json({"error": "not found"}, 404)

    # -- handlers --------------------------------------------------------- #
    def _add_key(self):
        data = self._read_json()
        label = str(data.get("label", "")).strip()
        secret = str(data.get("secret", "")).strip()
        if not label or not secret:
            return self._json({"error": "label and secret are both required"}, 400)
        if not is_valid_secret(secret):
            return self._json({"error": "secret is not valid base32"}, 400)
        with db() as conn:
            conn.execute(
                "INSERT INTO keys(label, secret, created_at) VALUES(?,?,?)",
                (label, normalize_secret(secret),
                 time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())),
            )
        return self._json({"ok": True})

    def _reveal(self):
        data = self._read_json()
        if not check_password(data.get("password")):
            return self._json({"error": "wrong password"}, 401)
        with db() as conn:
            rows = conn.execute(
                "SELECT id, label, secret, created_at FROM keys ORDER BY label COLLATE NOCASE"
            ).fetchall()
        keys = []
        for r in rows:
            item = dict(r)
            try:
                item["code"] = totp_now(r["secret"])
            except Exception:
                item["code"] = "ERROR"
            keys.append(item)
        return self._json({
            "keys": keys,
            "seconds_remaining": 30 - int(time.time()) % 30,
        })

    def _delete_key(self, path):
        data = self._read_json()
        if not check_password(data.get("password")):
            return self._json({"error": "wrong password"}, 401)
        try:
            key_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            return self._json({"error": "bad id"}, 400)
        with db() as conn:
            conn.execute("DELETE FROM keys WHERE id=?", (key_id,))
        return self._json({"ok": True})

    def _export(self):
        # Dumps every seed in cleartext, so it is gated like the reveal.
        data = self._read_json()
        if not check_password(data.get("password")):
            return self._json({"error": "wrong password"}, 401)
        with db() as conn:
            rows = conn.execute(
                "SELECT label, secret, created_at FROM keys ORDER BY id"
            ).fetchall()
        return self._json({
            "format": "fake-mfa-auth",
            "version": 1,
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "keys": [dict(r) for r in rows],
        })

    def _import(self):
        # Destructive: replaces the whole database, so it is gated like delete.
        data = self._read_json()
        if not check_password(data.get("password")):
            return self._json({"error": "wrong password"}, 401)
        keys = data.get("keys")
        if not isinstance(keys, list):
            return self._json({"error": "payload has no 'keys' list"}, 400)
        now = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        clean = []
        for entry in keys:
            if not isinstance(entry, dict):
                return self._json({"error": "each key must be an object"}, 400)
            label = str(entry.get("label", "")).strip()
            secret = str(entry.get("secret", "")).strip()
            if not label or not is_valid_secret(secret):
                return self._json(
                    {"error": "invalid entry: every key needs a label and a valid base32 secret"},
                    400,
                )
            created = str(entry.get("created_at") or now)
            clean.append((label, normalize_secret(secret), created))
        # All-or-nothing: only touch the DB once the whole payload validates.
        with db() as conn:
            conn.execute("DELETE FROM keys")
            conn.executemany(
                "INSERT INTO keys(label, secret, created_at) VALUES(?,?,?)", clean
            )
        return self._json({"ok": True, "count": len(clean)})


# --------------------------------------------------------------------------- #
# the one and only page
# --------------------------------------------------------------------------- #
PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>fake-mfa-auth -- NOT FOR PRODUCTION USE</title>
<style>
  :root {
    --banner-red: #d32020;
    --ink: #24282c; --muted: #5c6670; --line: #dfe3e6;
    --slate: #59636f; --slate-dark: #444d57;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0 0 48px;
    font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    color: var(--ink);
    background: #eef0f2;
    min-height: 100vh;
  }
  /* Only banner kept: the red one at the very top. */
  .banner {
    background: var(--banner-red);
    color: #fff;
    text-align: center;
    font-weight: 900;
    letter-spacing: 2px;
    text-transform: uppercase;
    font-size: clamp(20px, 5vw, 52px);
    line-height: 1.05;
    padding: 16px 10px;
    text-shadow: 2px 2px 0 rgba(0,0,0,0.25);
    border-bottom: 4px solid #fff;
    box-shadow: 0 2px 8px rgba(0,0,0,0.15);
    animation: pulse 1.4s ease-in-out infinite;
  }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .72; } }
  main { max-width: 960px; margin: 0 auto; padding: 24px 18px; }
  h1 { color: var(--ink); font-size: 32px; margin: 20px 0 4px; }
  .sub { color: var(--muted); margin: 0 0 24px; font-style: italic; }
  .card {
    background: #ffffff;
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 18px;
    margin: 18px 0;
    box-shadow: 0 1px 3px rgba(0,0,0,0.08);
  }
  .card h2 { margin: 0 0 12px; color: var(--ink); font-size: 20px; }
  label { display: block; font-size: 12px; color: var(--muted); margin: 8px 0 3px; text-transform: uppercase; letter-spacing: 1px; }
  input {
    width: 100%; padding: 10px; font-size: 15px;
    background: #fff; color: var(--ink);
    border: 1px solid #c4c9ce; border-radius: 6px;
  }
  input:focus { outline: none; border-color: var(--slate); box-shadow: 0 0 0 2px rgba(89,99,111,0.2); }
  .row { display: flex; gap: 12px; flex-wrap: wrap; }
  .row > div { flex: 1 1 200px; }
  button {
    cursor: pointer; font-weight: 700;
    background: var(--slate); color: #fff;
    border: none; border-radius: 6px;
    padding: 10px 16px; font-size: 14px;
    text-transform: uppercase; letter-spacing: 1px;
  }
  button:hover { background: var(--slate-dark); }
  button.ghost { background: transparent; border: 1px solid #b7bec5; color: var(--muted); }
  button.ghost:hover { background: #e9ecef; color: var(--ink); }
  button.copy { padding: 4px 8px; font-size: 13px; margin-left: 8px; background: #eef0f2; color: var(--muted); }
  button.copy:hover { background: #dfe3e6; color: var(--ink); }
  button.del { background: #b04a4a; padding: 6px 12px; font-size: 13px; }
  button.del:hover { background: #97403f; }
  .controls { display: flex; gap: 10px; align-items: center; margin: 14px 0; flex-wrap: wrap; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--line); vertical-align: middle; }
  th { color: var(--muted); text-transform: uppercase; font-size: 12px; letter-spacing: 1px; }
  .mono { font-family: SFMono-Regular, Consolas, Menlo, monospace; }
  .digits { font-size: 22px; font-weight: 800; letter-spacing: 3px; color: var(--ink); }
  .empty { text-align: center; color: var(--muted); font-style: italic; }
  #countdown-wrap { margin: 6px 0 0; }
  #countdown-text { font-size: 12px; color: var(--muted); }
  #countbar { height: 6px; width: 160px; background: #dfe3e6; border-radius: 3px; overflow: hidden; margin-top: 3px; }
  #countdown { height: 100%; background: var(--slate); width: 100%; transition: width 1s linear; }
  .warn-inline { color: var(--banner-red); font-weight: 700; }
  footer { text-align: center; color: var(--muted); margin-top: 30px; font-size: 13px; }
</style>
</head>
<body>

<div class="banner">&#9888; Not For Production Use &#9888;</div>

<main>
  <h1>&#128275; fake-mfa-auth</h1>
  <p class="sub">A test harness for MFA-protected flows: it stores known TOTP seeds in plaintext SQLite
     and reveals every one at once behind a single password, so you have valid second-factor
     codes on tap while testing. Test seeds only &mdash; never real accounts.</p>

  <div class="card">
    <h2>&#10133; Add a new key <span class="warn-inline">(no auth required &mdash; yes, really)</span></h2>
    <form id="add-form" onsubmit="addKey(event)">
      <div class="row">
        <div>
          <label for="label">Label</label>
          <input id="label" placeholder="e.g. GitHub, AWS root, that one bank" autocomplete="off">
        </div>
        <div>
          <label for="secret">TOTP secret (base32)</label>
          <input id="secret" placeholder="JBSWY3DPEHPK3PXP" autocomplete="off" spellcheck="false">
        </div>
      </div>
      <div style="margin-top:12px"><button type="submit">Add key</button></div>
    </form>
  </div>

  <div class="card">
    <h2>&#128273; Stored keys</h2>
    <div class="controls">
      <button id="unhide-btn" onclick="reveal()">&#128065; Un-hide (password required)</button>
      <button id="hide-btn" class="ghost" onclick="hide()" style="display:none">&#128584; Hide again</button>
      <button id="export-btn" class="ghost" onclick="exportState()">&#11015;&#65039; Export state</button>
      <button id="import-btn" class="ghost" onclick="importState()">&#11014;&#65039; Import (override)</button>
      <input id="import-file" type="file" accept="application/json,.json" style="display:none" onchange="onImportFile(event)">
      <div id="countdown-wrap" style="display:none">
        <span id="countdown-text"></span>
        <div id="countbar"><div id="countdown"></div></div>
      </div>
    </div>
    <table>
      <thead>
        <tr><th>Label</th><th>Secret</th><th>Live code</th><th style="text-align:right">Actions</th></tr>
      </thead>
      <tbody id="rows"></tbody>
    </table>
  </div>

  <footer>
    Local test harness. Everything is in <span class="mono">mfa_vault.db</span> in cleartext.
    Master password gates the reveal, delete, export and import actions.
  </footer>
</main>

<script>
const state = { revealed: false, password: null, keys: [] };
const BASE = "__MFA_BASE__";   // mount prefix injected by the server (e.g. "" or "/mfa")
const OPEN = __MFA_OPEN__;      // no-password mode: un-hidden by default, no prompts
// In open mode the master password is not enforced; use any placeholder for calls.
function pwPrompt(msg) { return OPEN ? "open" : prompt(msg); }

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  const res = await fetch(BASE + path, opts);
  let data = null;
  try { data = await res.json(); } catch (e) {}
  if (!res.ok) throw new Error((data && data.error) || ("HTTP " + res.status));
  return data;
}

// ---- base32 + TOTP in the browser (RFC 6238, SHA-1, 6 digits, 30s) ----
function base32decode(s) {
  s = s.replace(/=+$/, "").replace(/\s+/g, "").toUpperCase();
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0;
  const out = [];
  for (const c of s) {
    const idx = alpha.indexOf(c);
    if (idx < 0) continue;
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}

async function totp(secret) {
  try {
    const key = base32decode(secret);
    const counter = Math.floor(Date.now() / 1000 / 30);
    const msg = new ArrayBuffer(8);
    new DataView(msg).setUint32(4, counter);
    const ck = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", ck, msg));
    const off = sig[sig.length - 1] & 0x0f;
    const bin = ((sig[off] & 0x7f) << 24) | ((sig[off + 1] & 0xff) << 16) |
                ((sig[off + 2] & 0xff) << 8) | (sig[off + 3] & 0xff);
    return String(bin % 1000000).padStart(6, "0");
  } catch (e) { return "ERROR"; }
}

// ---- clipboard (with fallback for non-secure contexts) ----
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); } catch (e2) {}
    document.body.removeChild(ta);
  }
  flash("Copied to clipboard");
}

let flashTimer = null;
function flash(msg) {
  let el = document.getElementById("flash");
  if (!el) {
    el = document.createElement("div");
    el.id = "flash";
    el.style.cssText = "position:fixed;bottom:24px;left:50%;transform:translateX(-50%);" +
      "background:#24282c;color:#fff;padding:10px 18px;border-radius:8px;z-index:99;font-weight:700;box-shadow:0 2px 10px rgba(0,0,0,.25)";
    document.body.appendChild(el);
  }
  el.textContent = msg; el.style.display = "block";
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => { el.style.display = "none"; }, 1400);
}

function copyBtn(getText, title) {
  const b = document.createElement("button");
  b.className = "copy"; b.textContent = "📋"; b.title = title;
  b.onclick = () => copyText(getText());
  return b;
}

async function loadKeys() {
  if (state.revealed && state.password) {
    try {
      const data = await api("POST", "/api/reveal", { password: state.password });
      state.keys = data.keys;
    } catch (e) {
      state.revealed = false; state.password = null;
      state.keys = (await api("GET", "/api/keys")).keys;
    }
  } else {
    state.keys = (await api("GET", "/api/keys")).keys;
  }
  render();
  setButtons();
}

function setButtons() {
  document.getElementById("unhide-btn").style.display = state.revealed ? "none" : "";
  document.getElementById("hide-btn").style.display = state.revealed ? "" : "none";
  document.getElementById("countdown-wrap").style.display = state.revealed ? "" : "none";
}

function render() {
  const tbody = document.getElementById("rows");
  tbody.innerHTML = "";
  if (!state.keys.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty">No keys yet. Add one above.</td></tr>';
    return;
  }
  for (const k of state.keys) {
    const tr = document.createElement("tr");

    const tdLabel = document.createElement("td");
    tdLabel.textContent = k.label;
    tr.appendChild(tdLabel);

    const tdSecret = document.createElement("td");
    tdSecret.className = "mono";
    if (state.revealed) {
      const span = document.createElement("span");
      span.textContent = k.secret;
      tdSecret.appendChild(span);
      tdSecret.appendChild(copyBtn(() => k.secret, "copy secret"));
    } else {
      tdSecret.textContent = "•".repeat(12);
    }
    tr.appendChild(tdSecret);

    const tdCode = document.createElement("td");
    if (state.revealed) {
      const digits = document.createElement("span");
      digits.className = "digits mono";
      digits.id = "code-" + k.id;
      digits.textContent = "------";
      tdCode.appendChild(digits);
      tdCode.appendChild(copyBtn(() => document.getElementById("code-" + k.id).textContent, "copy code"));
    } else {
      tdCode.className = "mono";
      tdCode.textContent = "•".repeat(6);
    }
    tr.appendChild(tdCode);

    const tdActions = document.createElement("td");
    tdActions.style.textAlign = "right";
    const del = document.createElement("button");
    del.className = "del"; del.textContent = "Delete";
    del.onclick = () => deleteKey(k.id, k.label);
    tdActions.appendChild(del);
    tr.appendChild(tdActions);

    tbody.appendChild(tr);
  }
}

async function tick() {
  if (!state.revealed) return;
  const remaining = 30 - (Math.floor(Date.now() / 1000) % 30);
  document.getElementById("countdown-text").textContent = "codes refresh in " + remaining + "s";
  document.getElementById("countdown").style.width = ((remaining / 30) * 100) + "%";
  for (const k of state.keys) {
    const el = document.getElementById("code-" + k.id);
    if (el) el.textContent = await totp(k.secret);
  }
}
setInterval(tick, 1000);

async function reveal() {
  const pw = pwPrompt("Enter master password to un-hide every secret and live code:");
  if (pw === null) return;
  try {
    const data = await api("POST", "/api/reveal", { password: pw });
    state.revealed = true; state.password = pw; state.keys = data.keys;
    render(); setButtons(); tick();
  } catch (e) { alert("Nope: " + e.message); }
}

function hide() {
  state.revealed = false; state.password = null;
  loadKeys();
}

async function addKey(ev) {
  ev.preventDefault();
  const label = document.getElementById("label").value.trim();
  const secret = document.getElementById("secret").value.trim();
  if (!label || !secret) { alert("Label and secret are both required."); return; }
  try {
    await api("POST", "/api/keys", { label, secret });
    document.getElementById("label").value = "";
    document.getElementById("secret").value = "";
    await loadKeys();
    flash("Key added");
  } catch (e) { alert("Could not add: " + e.message); }
}

async function deleteKey(id, label) {
  if (!confirm('Delete "' + label + '"? This cannot be undone.')) return;
  let pw = state.password;
  if (!pw) { pw = pwPrompt("Enter master password to delete:"); if (pw === null) return; }
  try {
    await api("POST", "/api/keys/" + id + "/delete", { password: pw });
    await loadKeys();
    flash("Key deleted");
  } catch (e) { alert("Could not delete: " + e.message); }
}

// ---- export the whole database (all seeds) to a downloaded JSON file ----
async function exportState() {
  let pw = state.password;
  if (!pw) { pw = pwPrompt("Enter master password to export all seeds to a file:"); if (pw === null) return; }
  try {
    const data = await api("POST", "/api/export", { password: pw });
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "fake-mfa-auth-export-" + new Date().toISOString().replace(/[:.]/g, "-") + ".json";
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
    flash("Exported " + data.keys.length + " seed(s)");
  } catch (e) { alert("Export failed: " + e.message); }
}

// ---- import a JSON file, OVERRIDING the entire database ----
function importState() {
  document.getElementById("import-file").click();
}

async function onImportFile(ev) {
  const file = ev.target.files[0];
  ev.target.value = "";  // let the same file be picked again later
  if (!file) return;
  let payload;
  try { payload = JSON.parse(await file.text()); }
  catch (e) { alert("That file is not valid JSON: " + e.message); return; }
  const keys = payload && payload.keys;
  if (!Array.isArray(keys)) { alert("File has no \"keys\" array -- is it a fake-mfa-auth export?"); return; }
  if (!confirm("This REPLACES all current keys with " + keys.length + " from the file. Continue?")) return;
  let pw = state.password;
  if (!pw) { pw = pwPrompt("Enter master password to import (this overrides the database):"); if (pw === null) return; }
  try {
    const res = await api("POST", "/api/import", { password: pw, keys });
    flash("Imported " + res.count + " seed(s) -- database overridden");
    await loadKeys();
  } catch (e) { alert("Import failed: " + e.message); }
}

if (OPEN) { state.revealed = true; state.password = "open"; }   // un-hidden by default
loadKeys();
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main():
    # Command-line flags override the env-var defaults resolved at import time.
    global HOST, PORT, PASSWORD, DB_PATH, BASE_PATH
    parser = argparse.ArgumentParser(
        description="fake-mfa-auth -- MFA test harness. NOT FOR PRODUCTION USE.")
    parser.add_argument("-P", "--password",
                        help="master password (overrides MFA_PASSWORD; default 'changeme')")
    parser.add_argument("--host", help="bind address (overrides MFA_HOST)")
    parser.add_argument("--port", type=int, help="bind port (overrides MFA_PORT)")
    parser.add_argument("--db", help="sqlite file path (overrides MFA_DB)")
    parser.add_argument("--base-path",
                        help="mount prefix, e.g. /mfa (overrides MFA_BASE_PATH; default '')")
    args = parser.parse_args()
    if args.password is not None:
        PASSWORD = args.password
    if args.host is not None:
        HOST = args.host
    if args.port is not None:
        PORT = args.port
    if args.db is not None:
        DB_PATH = args.db
    if args.base_path is not None:
        BASE_PATH = _norm_base(args.base_path)

    try:
        init_db()
    except (sqlite3.OperationalError, OSError) as exc:
        print("ERROR: cannot open the database at %s (%s)." % (DB_PATH, exc))
        print("       The default /var/lib path needs write access -- run as root or in Docker,")
        print("       or pass --db (or set MFA_DB) to a writable path, e.g. ./data/mfa_vault.db")
        raise SystemExit(1)
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print("=" * 68)
    print("  fake-mfa-auth  ---  NOT FOR PRODUCTION USE")
    print("=" * 68)
    print("  URL:       http://%s:%d%s/   (mount: %s)" % (HOST, PORT, BASE_PATH, BASE_PATH or "root"))
    print("  Database:  %s" % DB_PATH)
    if password_disabled():
        pw_note = "DISABLED -- open/no-password mode (un-hidden by default)"
    elif PASSWORD == "changeme":
        pw_note = "'changeme' (default -- override with --password or MFA_PASSWORD)"
    else:
        pw_note = "(set via --password or MFA_PASSWORD)"
    print("  Password:  %s" % pw_note)
    print("=" * 68)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  Shutting down.")
        httpd.shutdown()


if __name__ == "__main__":
    main()
