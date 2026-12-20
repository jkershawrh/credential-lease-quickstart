"""A credential lease registry: every long-lived credential is a liability with a countdown.

The failure this component exists for was measured three times in one
week on the source lab: an API key minted with its `expiresAt` never
recorded (the stack goes dark on a date nobody wrote down); keys lost
to parser failures with no list endpoint to find them; a standing
shared credential whose rotation was a coordinated release event. And
the class that motivated it in production: a leaked key in a cloud
environment whose owner, scope, and expiry nobody could state.

The registry inverts the default: a credential that is NOT registered
is the anomaly, and a registration without an expiry is the HIGHEST
risk state, not a detail.

  REGISTER   a lease records metadata only: id, kind, owner, expiry
             (ISO), rotation window — and a short fingerprint of the
             credential's VALUE for identity (never the value itself;
             submitting a value field is refused loudly).
  WATCH      every lease is in one of four states: OK, RENEW_SOON
             (inside the rotation window), EXPIRED, UNKNOWN_EXPIRY —
             and UNKNOWN_EXPIRY outranks EXPIRED on the risk scale,
             because a dark date cannot be planned around.
  RENEW      rotations are recorded, not silent: renew(id, new expiry)
             appends to the lease's history — when it rotated, who
             rotated it — so "was this rotated?" is a query, not an
             archaeology dig.
  REPORT     /metrics exports days-to-expiry per lease and counts by
             state; the journal records every registration, renewal,
             and revocation. Orphans (no owner) are flagged.

The registry holds no secrets and verifies nothing — it is the
accounting layer that answers the question the incident response
couldn't: what credentials exist, who owns them, when do they die, and
which ones are already dead.
"""

import hashlib
import json
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

CONFIG_PATH = os.environ.get("LEASE_CONFIG", "/etc/credential-lease/policy.yaml")
JOURNAL_PATH = os.environ.get("LEASE_JOURNAL", "")

log = logging.getLogger("credential-lease")

# --- state --------------------------------------------------------------------

_leases = {}   # lease id -> {kind, owner, expires_at (ISO|None), rotation_window_days,
               #  fingerprint, history: [], revoked: bool, created_at}
_journal = []


def record(event, **fields):
    entry = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **fields}
    _journal.append(entry)
    if JOURNAL_PATH:
        with open(JOURNAL_PATH, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
    return entry


def load_config(path=None):
    with open(path or CONFIG_PATH, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


FORBIDDEN_VALUE_FIELDS = ("value", "secret", "api_key", "token", "password")


def fingerprint_of(value):
    """A 12-hex identity for a credential VALUE. The value itself is
    never stored — only this prefix, so two registrations of the same
    key can be recognized without the registry holding anything usable."""
    return hashlib.sha256(str(value).encode()).hexdigest()[:12]


def parse_expiry(expires_at):
    if not expires_at:
        return None
    try:
        return datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        raise ValueError(f"expires_at is not an ISO timestamp: {expires_at!r}")


def register(lease_id, kind, owner, expires_at=None, rotation_window_days=14,
             fingerprint=None, payload=None):
    """REGISTER a lease. Refuses credential VALUES loudly."""
    payload = payload or {}
    for field in FORBIDDEN_VALUE_FIELDS:
        if payload.get(field):
            # the registry must never become a place credentials live
            record("register_rejected", lease=lease_id,
                   reason=f"payload carried a value field ({field})")
            raise ValueError(
                f"refusing registration: payload carries '{field}' — "
                "the registry stores metadata only"
            )
    if lease_id in _leases:
        record("register_rejected", lease=lease_id, reason="already registered")
        raise ValueError("lease already registered")
    expiry = parse_expiry(expires_at)
    _leases[lease_id] = {
        "lease_id": lease_id,
        "kind": kind,
        "owner": owner,
        "expires_at": expires_at,
        "rotation_window_days": int(rotation_window_days),
        "fingerprint": fingerprint,
        "revoked": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "history": [],
    }
    record("registered", lease=lease_id, kind=kind, owner=owner,
           expires_at=expires_at or "(unknown)")
    return _leases[lease_id]


def state_of(lease, now=None):
    """The four states, with UNKNOWN_EXPIRY outranking EXPIRED."""
    now = now or datetime.now(timezone.utc)
    if lease["revoked"]:
        return "REVOKED"
    if not lease.get("expires_at"):
        return "UNKNOWN_EXPIRY"   # a dark date cannot be planned around
    expiry = parse_expiry(lease["expires_at"])
    if expiry is None:
        return "UNKNOWN_EXPIRY"
    if expiry <= now:
        return "EXPIRED"
    window = timedelta(days=lease["rotation_window_days"])
    if expiry - now <= window:
        return "RENEW_SOON"
    return "OK"


def days_remaining(lease, now=None):
    now = now or datetime.now(timezone.utc)
    expiry = parse_expiry(lease.get("expires_at"))
    if expiry is None:
        return -1  # unknown: exported as a sentinel, never mixed with real days
    return (expiry - now).days


def renew(lease_id, new_expires_at, actor="unattributed"):
    """RENEW: rotations are recorded, never silent."""
    lease = _leases.get(lease_id)
    if lease is None:
        return None
    new_expiry = parse_expiry(new_expires_at)
    lease["history"].append({
        "rotated_at": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "from": lease.get("expires_at"),
        "to": new_expires_at,
    })
    lease["expires_at"] = new_expires_at
    record("renewed", lease=lease_id, actor=actor, expires_at=new_expires_at)
    return lease


def revoke(lease_id):
    lease = _leases.get(lease_id)
    if lease is None:
        return False
    lease["revoked"] = True
    record("revoked", lease=lease_id)
    return True


def risk_report(now=None):
    """The answer to the incident-response question: what exists, who
    owns it, when does it die, which are already dead — unknowns and
    orphans first, because those are the ones nobody can plan around."""
    rows = []
    for lease in _leases.values():
        rows.append({
            "lease_id": lease["lease_id"],
            "kind": lease["kind"],
            "owner": lease["owner"] or None,
            "state": state_of(lease, now),
            "days_remaining": days_remaining(lease, now),
            "orphan": lease["owner"] is None,
            "rotations": len(lease["history"]),
        })
    # risk order: unknown expiry and orphans first, then expiry proximity
    rank = {"UNKNOWN_EXPIRY": 0, "EXPIRED": 1, "RENEW_SOON": 2, "OK": 3, "REVOKED": 4}
    # not-orphan: False (0) for orphans, so they sort first
    rows.sort(key=lambda r: (not r["orphan"], rank[r["state"]], r["days_remaining"]))
    return rows


# --- http ---------------------------------------------------------------------

CONFIG = {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self, status, payload):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
            ctype = "application/json"
        elif isinstance(payload, str):
            payload = payload.encode()
            ctype = "text/plain; version=0.0.4"
        else:
            ctype = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return body if isinstance(body, dict) else None

    def do_GET(self):  # noqa: N802 - http.server naming
        path = self.path.rstrip("/")
        if path in ("/healthz", "/readyz"):
            self._respond(200, {"status": "ok", "leases": len(_leases)})
            return
        if path == "/api/v1/leases":
            self._respond(200, risk_report())
            return
        if path == "/api/v1/journal":
            self._respond(200, _journal[-100:])
            return
        if path == "/metrics":
            lines = []
            counts = {}
            for lease in _leases.values():
                state = state_of(lease)
                counts[state] = counts.get(state, 0) + 1
                days = days_remaining(lease)
                lines.append(
                    f'credential_lease_days_remaining{{lease="{lease["lease_id"]}",'
                    f'kind="{lease["kind"]}",owner="{lease["owner"] or "orphan"}"}} {days}')
            for state, n in sorted(counts.items()):
                lines.append(f'credential_lease_state_count{{state="{state}"}} {n}')
            self._respond(200, "\n".join(lines) + "\n" if lines else "")
            return
        self._respond(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802 - http.server naming
        path = self.path.rstrip("/")
        body = self._read_body()
        if body is None:
            self._respond(400, {"error": "body is not a JSON object"})
            return
        if path == "/api/v1/leases":
            lease_id = body.get("lease_id")
            if not isinstance(lease_id, str) or not lease_id:
                self._respond(400, {"error": "lease_id is required"})
                return
            try:
                lease = register(
                    lease_id, body.get("kind", "unknown"), body.get("owner"),
                    body.get("expires_at"), body.get("rotation_window_days", 14),
                    body.get("fingerprint"), body,
                )
            except ValueError as error:
                self._respond(400, {"error": str(error)})
                return
            self._respond(201, {"lease_id": lease_id,
                                "state": state_of(lease)})
            return
        if path == "/api/v1/renew":
            lease_id = body.get("lease_id")
            new_expiry = body.get("new_expires_at")
            if not lease_id or not new_expiry:
                self._respond(400, {"error": "lease_id and new_expires_at are required"})
                return
            try:
                lease = renew(lease_id, new_expiry, body.get("actor", "unattributed"))
            except ValueError as error:
                self._respond(400, {"error": str(error)})
                return
            if lease is None:
                self._respond(404, {"error": "unknown lease"})
                return
            self._respond(200, {"lease_id": lease_id, "state": state_of(lease)})
            return
        if path == "/api/v1/revoke":
            lease_id = body.get("lease_id")
            if not lease_id:
                self._respond(400, {"error": "lease_id is required"})
                return
            done = revoke(lease_id)
            self._respond(200 if done else 404, {"revoked": done})
            return
        self._respond(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        return


class Server(ThreadingHTTPServer):
    request_queue_size = 128


def main():
    global CONFIG  # noqa: PLW0603 - set once
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s",
                        stream=sys.stdout)
    CONFIG = load_config()
    listen = os.environ.get("LEASE_LISTEN", "0.0.0.0:8080")
    host, _, port = listen.rpartition(":")
    log.info("credential lease registry on %s, %d lease(s) from config",
             listen, len(_leases))
    Server((host or "0.0.0.0", int(port)), Handler).serve_forever()


if __name__ == "__main__":
    main()
