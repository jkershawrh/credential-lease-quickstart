"""End-to-end: the registry over HTTP — the incident question answered in one call."""

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"
NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def server():
    r = load("lease_e2e", SRC / "lease.py")
    r._leases.clear()
    r._journal.clear()
    r.JOURNAL_PATH = ""
    server = r.Server(("127.0.0.1", 0), r.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield r, port
    server.shutdown()


def call(port, method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data,
        headers={"Content-Type": "application/json"}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def get_text(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
        return response.read().decode()


def test_the_full_lifecycle_over_http(server):
    r, port = server
    near = (NOW + timedelta(days=5)).isoformat()
    far = (NOW + timedelta(days=200)).isoformat()

    # 1. registering a VALUE is refused — the registry is metadata only
    status, body = call(port, "POST", "/api/v1/leases",
                        {"lease_id": "bad", "owner": "team-a", "value": "sk-real-key"})
    assert status == 400 and "metadata only" in body["error"]

    # 2. register two leases: one dark, one inside its rotation window
    status, body = call(port, "POST", "/api/v1/leases",
                        {"lease_id": "standing-shared", "kind": "api-key",
                         "owner": None, "expires_at": None})
    assert status == 201 and body["state"] == "UNKNOWN_EXPIRY"
    status, body = call(port, "POST", "/api/v1/leases",
                        {"lease_id": "tenant-key", "kind": "api-key",
                         "owner": "platform-team", "expires_at": near})
    assert status == 201 and body["state"] == "RENEW_SOON"

    # 3. renew the near one; the rotation is recorded with an actor
    status, body = call(port, "POST", "/api/v1/renew",
                        {"lease_id": "tenant-key", "new_expires_at": far,
                         "actor": "jkershaw"})
    assert status == 200 and body["state"] == "OK"

    # 4. the risk report answers the incident question, worst first
    status, report = call(port, "GET", "/api/v1/leases")
    assert status == 200
    assert report[0]["lease_id"] == "standing-shared"
    assert report[0]["state"] == "UNKNOWN_EXPIRY" and report[0]["orphan"] is True

    # 5. metrics expose days-to-expiry and state counts
    metrics = get_text(port, "/metrics")
    assert 'credential_lease_days_remaining{lease="tenant-key"' in metrics
    assert 'credential_lease_state_count{state="UNKNOWN_EXPIRY"} 1' in metrics

    # 6. revoke; the lease stays on record but stops counting as live risk
    status, body = call(port, "POST", "/api/v1/revoke",
                        {"lease_id": "tenant-key"})
    assert status == 200 and body["revoked"] is True
    metrics = get_text(port, "/metrics")
    assert 'credential_lease_state_count{state="REVOKED"} 1' in metrics
