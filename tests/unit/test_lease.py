"""Unit tests: the four states, the value-refusal, and the risk order."""

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"


def load_registry():
    spec = importlib.util.spec_from_file_location("lease", SRC / "lease.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["lease"] = module
    spec.loader.exec_module(module)
    module._leases.clear()
    module._journal.clear()
    module.JOURNAL_PATH = ""
    return module


NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)


def iso(dt):
    return dt.isoformat()


# --- the four states ----------------------------------------------------------

def test_ok_renew_soon_expired_unknown():
    r = load_registry()
    r.register("far", "api-key", "team-a", iso(NOW + timedelta(days=90)))
    r.register("soon", "api-key", "team-a", iso(NOW + timedelta(days=10)))
    r.register("dead", "api-key", "team-a", iso(NOW - timedelta(days=1)))
    r.register("dark", "api-key", "team-a", None)  # the measured failure
    assert r.state_of(r._leases["far"], NOW) == "OK"
    assert r.state_of(r._leases["soon"], NOW) == "RENEW_SOON"
    assert r.state_of(r._leases["dead"], NOW) == "EXPIRED"
    assert r.state_of(r._leases["dark"], NOW) == "UNKNOWN_EXPIRY"


def test_unknown_expiry_outranks_everything_in_risk_order():
    # a dark date cannot be planned around: an EXPIRED key can be
    # replaced on a schedule; an UNKNOWN one is a standing incident
    r = load_registry()
    r.register("expired", "api-key", "team-a", iso(NOW - timedelta(days=30)))
    r.register("dark", "api-key", "team-a", None)
    report = r.risk_report(NOW)
    assert report[0]["lease_id"] == "dark"
    assert report[0]["state"] == "UNKNOWN_EXPIRY"


# --- the value-refusal rule ---------------------------------------------------

def test_registering_a_value_is_refused_loudly():
    # the registry must never become a place credentials live
    r = load_registry()
    for field in ("value", "secret", "api_key", "token", "password"):
        try:
            r.register("x", "api-key", "team-a", None, payload={field: "the-real-thing"})
            assert False, f"must refuse {field}"
        except ValueError as error:
            assert "metadata only" in str(error)
    assert "x" not in r._leases
    # and the refusal is journaled
    assert any(e["event"] == "register_rejected" for e in r._journal)


def test_fingerprint_is_identity_not_a_credential():
    r = load_registry()
    fp = r.fingerprint_of("sk-some-real-key-value")
    assert len(fp) == 12 and "sk-some-real-key-value" != fp
    assert r.fingerprint_of("sk-some-real-key-value") == fp
    assert r.fingerprint_of("sk-other-key") != fp


# --- the lifecycle -------------------------------------------------------------

def test_renewal_is_recorded_not_silent():
    r = load_registry()
    r.register("k", "api-key", "team-a", iso(NOW + timedelta(days=5)))
    r.renew("k", iso(NOW + timedelta(days=95)), actor="jkershaw")
    lease = r._leases["k"]
    assert lease["history"] and lease["history"][0]["actor"] == "jkershaw"
    assert lease["history"][0]["from"] == iso(NOW + timedelta(days=5))
    assert r.state_of(lease, NOW) == "OK"   # 95 days out


def test_revoked_leaves_the_registry_but_stops_counting():
    r = load_registry()
    r.register("k", "api-key", "team-a", iso(NOW + timedelta(days=5)))
    assert r.revoke("k") is True
    assert r.state_of(r._leases["k"], NOW) == "REVOKED"
    assert r.revoke("ghost") is False


def test_days_remaining_unknown_sentinel():
    r = load_registry()
    r.register("known", "api-key", "team-a", iso(NOW + timedelta(days=3)))
    r.register("dark", "api-key", "team-a", None)
    assert r.days_remaining(r._leases["known"], NOW) == 3
    assert r.days_remaining(r._leases["dark"], NOW) == -1


# --- orphans and the risk report ------------------------------------------------

def test_orphans_rank_above_owned_leases():
    r = load_registry()
    r.register("owned", "api-key", "team-a", iso(NOW - timedelta(days=1)))
    r.register("orphan", "api-key", None, iso(NOW - timedelta(days=40)))
    report = r.risk_report(NOW)
    assert report[0]["lease_id"] == "orphan" and report[0]["orphan"] is True


def test_the_incident_question_is_answerable():
    r = load_registry()
    r.register("shared-standing", "api-key", None, None)
    r.register("tenant-key", "api-key", "platform-team", iso(NOW + timedelta(days=12)))
    report = r.risk_report(NOW)
    # what exists, who owns it, when does it die, which are dead:
    assert [(x["lease_id"], x["owner"], x["state"]) for x in report] == [
        ("shared-standing", None, "UNKNOWN_EXPIRY"),
        ("tenant-key", "platform-team", "RENEW_SOON"),
    ]
