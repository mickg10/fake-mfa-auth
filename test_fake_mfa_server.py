"""Tests for fake-mfa-auth. Run with `make test` (i.e. `uv run pytest`)."""

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import fake_mfa_server as srv

# RFC 6238 appendix B test vector (SHA-1): ASCII secret "12345678901234567890".
RFC_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


# --------------------------------------------------------------------------- #
# pure-function unit tests
# --------------------------------------------------------------------------- #
def test_normalize_secret_pads_and_uppercases():
    assert srv.normalize_secret("jbswy3dp ehpk3pxp") == "JBSWY3DPEHPK3PXP"
    # 16 chars is already a multiple of 8, so no padding is added.
    assert srv.normalize_secret("jbswy3dpehpk3pxp") == "JBSWY3DPEHPK3PXP"
    # 15 chars -> padded up to 16 with a single '='.
    assert srv.normalize_secret("JBSWY3DPEHPK3PX").endswith("=")


def test_is_valid_secret():
    assert srv.is_valid_secret("JBSWY3DPEHPK3PXP")
    assert srv.is_valid_secret("jbswy3dp ehpk3pxp")
    assert not srv.is_valid_secret("")
    assert not srv.is_valid_secret("   ")
    assert not srv.is_valid_secret("not-base32-!@#$")


def test_totp_matches_rfc6238_vector(monkeypatch):
    # RFC 6238: at T=59s the SHA-1 TOTP is 94287082; the low 6 digits are 287082.
    monkeypatch.setattr(srv.time, "time", lambda: 59)
    assert srv.totp_now(RFC_SECRET_B32) == "287082"


def test_totp_changes_across_time_steps(monkeypatch):
    monkeypatch.setattr(srv.time, "time", lambda: 0)
    first = srv.totp_now(RFC_SECRET_B32)
    monkeypatch.setattr(srv.time, "time", lambda: 30)
    second = srv.totp_now(RFC_SECRET_B32)
    assert first != second


def test_check_password(monkeypatch):
    monkeypatch.setattr(srv, "PASSWORD", "s3cret")
    assert srv.check_password("s3cret")
    assert not srv.check_password("nope")
    assert not srv.check_password(None)


def test_page_has_single_top_warning_banner():
    # Only the top red banner remains; the warning still appears (title + banner).
    assert srv.PAGE.count('class="banner"') == 1
    assert srv.PAGE.lower().count("not for production use") >= 2


# --------------------------------------------------------------------------- #
# HTTP integration tests
# --------------------------------------------------------------------------- #
@pytest.fixture
def base_url(tmp_path, monkeypatch):
    monkeypatch.setattr(srv, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(srv, "PASSWORD", "s3cret")
    srv.init_db()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % port
    finally:
        httpd.shutdown()


def _request(url, obj=None, method=None):
    data = json.dumps(obj).encode() if obj is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req) as resp:
            body = resp.read().decode()
            return resp.status, body
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _json_request(url, obj=None, method=None):
    status, body = _request(url, obj, method)
    return status, json.loads(body)


def test_page_served_on_root_and_mfa(base_url):
    for path in ("/", "/mfa"):
        status, body = _request(base_url + path)
        assert status == 200
        assert body.lower().count("not for production use") >= 2


def test_add_list_reveal_delete_flow(base_url):
    # add (no auth)
    status, data = _json_request(base_url + "/api/keys",
                                 {"label": "GitHub", "secret": RFC_SECRET_B32})
    assert status == 200 and data["ok"]

    # list is masked: no secret leaks without the password
    status, data = _json_request(base_url + "/api/keys")
    assert status == 200
    assert len(data["keys"]) == 1
    assert "secret" not in data["keys"][0]
    key_id = data["keys"][0]["id"]

    # reveal with the wrong password -> 401
    status, data = _json_request(base_url + "/api/reveal", {"password": "wrong"})
    assert status == 401

    # reveal with the right password -> secret + 6-digit code
    status, data = _json_request(base_url + "/api/reveal", {"password": "s3cret"})
    assert status == 200
    assert data["keys"][0]["secret"] == RFC_SECRET_B32
    assert len(data["keys"][0]["code"]) == 6

    # delete needs the password too
    status, _ = _json_request(base_url + "/api/keys/%d/delete" % key_id, {"password": "wrong"})
    assert status == 401
    status, data = _json_request(base_url + "/api/keys/%d/delete" % key_id, {"password": "s3cret"})
    assert status == 200 and data["ok"]

    status, data = _json_request(base_url + "/api/keys")
    assert data["keys"] == []


def test_add_rejects_missing_and_invalid(base_url):
    status, _ = _json_request(base_url + "/api/keys", {"label": "x", "secret": ""})
    assert status == 400
    status, _ = _json_request(base_url + "/api/keys", {"label": "x", "secret": "not base32 !!"})
    assert status == 400


def test_export_requires_password_and_dumps_seeds(base_url):
    _json_request(base_url + "/api/keys", {"label": "GitHub", "secret": RFC_SECRET_B32})

    status, _ = _json_request(base_url + "/api/export", {"password": "wrong"})
    assert status == 401

    status, data = _json_request(base_url + "/api/export", {"password": "s3cret"})
    assert status == 200
    assert data["format"] == "fake-mfa-auth"
    assert data["keys"][0]["label"] == "GitHub"
    assert data["keys"][0]["secret"] == RFC_SECRET_B32


def test_import_overrides_database(base_url):
    # seed one key that import should wipe
    _json_request(base_url + "/api/keys", {"label": "old", "secret": RFC_SECRET_B32})

    payload = {"keys": [
        {"label": "imported-a", "secret": "JBSWY3DPEHPK3PXP"},
        {"label": "imported-b", "secret": "GEZDGNBVGY3TQOJQ"},
    ]}

    status, _ = _json_request(base_url + "/api/import", {"password": "wrong", **payload})
    assert status == 401

    status, data = _json_request(base_url + "/api/import", {"password": "s3cret", **payload})
    assert status == 200 and data["count"] == 2

    status, listing = _json_request(base_url + "/api/keys")
    labels = sorted(k["label"] for k in listing["keys"])
    assert labels == ["imported-a", "imported-b"]  # "old" is gone


def test_import_rejects_invalid_without_touching_db(base_url):
    _json_request(base_url + "/api/keys", {"label": "keep-me", "secret": RFC_SECRET_B32})

    bad = {"keys": [{"label": "ok", "secret": "JBSWY3DPEHPK3PXP"},
                    {"label": "bad", "secret": "not base32 !!"}]}
    status, _ = _json_request(base_url + "/api/import", {"password": "s3cret", **bad})
    assert status == 400

    # the pre-existing key must be untouched (all-or-nothing import)
    status, listing = _json_request(base_url + "/api/keys")
    assert [k["label"] for k in listing["keys"]] == ["keep-me"]


# --------------------------------------------------------------------------- #
# command-line configuration (spawns the real script)
# --------------------------------------------------------------------------- #
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_until_up(base, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base + "/", timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("server did not come up")


def test_password_from_command_line(tmp_path):
    # --password must win even when MFA_PASSWORD is not set in the environment.
    port = _free_port()
    env = dict(os.environ)
    env.pop("MFA_PASSWORD", None)
    script = os.path.join(os.path.dirname(__file__), "fake_mfa_server.py")
    proc = subprocess.Popen(
        [sys.executable, script, "--password", "cli-pw",
         "--host", "127.0.0.1", "--port", str(port), "--db", str(tmp_path / "cli.db")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        base = "http://127.0.0.1:%d" % port
        _wait_until_up(base)
        assert _json_request(base + "/api/reveal", {"password": "cli-pw"})[0] == 200
        assert _json_request(base + "/api/reveal", {"password": "changeme"})[0] == 401
    finally:
        proc.terminate()


# --------------------------------------------------------------------------- #
# rebasable mount (base path)
# --------------------------------------------------------------------------- #
def test_normalize_base():
    assert srv._norm_base("") == ""
    assert srv._norm_base(None) == ""
    assert srv._norm_base("/mfa") == "/mfa"
    assert srv._norm_base("mfa/") == "/mfa"
    assert srv._norm_base("/mfa/") == "/mfa"


@pytest.fixture
def base_url_mfa(tmp_path, monkeypatch):
    monkeypatch.setattr(srv, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(srv, "PASSWORD", "s3cret")
    monkeypatch.setattr(srv, "BASE_PATH", "/mfa")
    srv.init_db()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % port
    finally:
        httpd.shutdown()


def test_rebased_page_injects_base_and_serves_api_under_prefix(base_url_mfa):
    # page served at the prefix, with the mount injected for the frontend to prepend
    status, body = _request(base_url_mfa + "/mfa")
    assert status == 200
    assert 'const BASE = "/mfa"' in body
    assert body.lower().count("not for production use") >= 2
    # full add -> list -> reveal flow, all under /mfa/api/*
    status, data = _json_request(base_url_mfa + "/mfa/api/keys",
                                 {"label": "GH", "secret": RFC_SECRET_B32})
    assert status == 200 and data["ok"]
    status, data = _json_request(base_url_mfa + "/mfa/api/keys")
    assert len(data["keys"]) == 1
    status, data = _json_request(base_url_mfa + "/mfa/api/reveal", {"password": "s3cret"})
    assert status == 200 and data["keys"][0]["secret"] == RFC_SECRET_B32


def test_base_path_from_command_line(tmp_path):
    port = _free_port()
    env = dict(os.environ)
    env.pop("MFA_BASE_PATH", None)
    script = os.path.join(os.path.dirname(__file__), "fake_mfa_server.py")
    proc = subprocess.Popen(
        [sys.executable, script, "--password", "cli-pw", "--base-path", "/mfa",
         "--host", "127.0.0.1", "--port", str(port), "--db", str(tmp_path / "b.db")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        base = "http://127.0.0.1:%d" % port
        # readiness probe on the prefixed page
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                if urllib.request.urlopen(base + "/mfa", timeout=1).status == 200:
                    break
            except Exception:
                time.sleep(0.1)
        assert _json_request(base + "/mfa/api/reveal", {"password": "cli-pw"})[0] == 200
    finally:
        proc.terminate()
        proc.wait(timeout=5)


# --------------------------------------------------------------------------- #
# open / no-password mode
# --------------------------------------------------------------------------- #
def test_password_disabled_and_check(monkeypatch):
    monkeypatch.setattr(srv, "PASSWORD", "nopassword")
    assert srv.password_disabled()
    assert srv.check_password("literally anything")
    assert srv.check_password(None)
    monkeypatch.setattr(srv, "PASSWORD", "")
    assert srv.password_disabled()
    monkeypatch.setattr(srv, "PASSWORD", "s3cret")
    assert not srv.password_disabled()
    assert not srv.check_password("nope")


@pytest.fixture
def base_url_open(tmp_path, monkeypatch):
    monkeypatch.setattr(srv, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(srv, "PASSWORD", "nopassword")
    srv.init_db()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield "http://127.0.0.1:%d" % port
    finally:
        httpd.shutdown()


def test_open_mode_unhides_without_password(base_url_open):
    status, body = _request(base_url_open + "/")
    assert status == 200 and "const OPEN = true" in body
    _json_request(base_url_open + "/api/keys", {"label": "GH", "secret": RFC_SECRET_B32})
    status, data = _json_request(base_url_open + "/api/reveal", {"password": ""})
    assert status == 200
    assert data["keys"][0]["secret"] == RFC_SECRET_B32
    assert len(data["keys"][0]["code"]) == 6
    status, _ = _json_request(base_url_open + "/api/export", {"password": "whatever"})
    assert status == 200


def test_default_is_not_open(base_url):
    status, body = _request(base_url + "/")
    assert "const OPEN = false" in body
