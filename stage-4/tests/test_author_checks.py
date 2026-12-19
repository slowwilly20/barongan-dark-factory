"""Specification-derived verification tests for Exposure Stage 1."""
from __future__ import annotations

import importlib
import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client_and_db(tmp_path: Path, monkeypatch):
    db_path = tmp_path / "exposure.db"
    monkeypatch.setenv("EXPOSURE_DB_PATH", str(db_path))
    from exposure import main as main_mod
    from exposure.storage import Storage

    main_mod.storage.close()
    main_mod.storage = Storage(str(db_path))
    with TestClient(main_mod.app) as client:
        yield client, main_mod, db_path


def reset_default(client: TestClient):
    payload = {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scan",
        "ops_token": "tok-ops",
    }
    r = client.post("/_test/reset", json=payload)
    assert r.status_code == 204
    return payload


def auth(tok: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {tok}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def test_health_and_reset_validation(client_and_db):
    client, _, _ = client_and_db
    health_response = client.get("/health")
    assert health_response.status_code == 200
    assert health_response.json() == {"status": "ok"}

    reset_default(client)
    # Invalid reset bodies must return 422 and preserve existing state
    bad_bodies = [
        {},
        {
            "teams": [{"team_id": "t1", "token": "a"}],
            "deployments": [{"deployment_id": "d1", "team_id": "unknown", "criticality": 3, "windows": [0]}],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "tok-dup"}],
            "deployments": [],
            "feed_token": "tok-dup",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "a", "extra": 1}],
            "deployments": [],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "a"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
    ]
    for b in bad_bodies:
        r = client.post("/_test/reset", json=b)
        assert r.status_code == 422
        assert r.json()["error"]["code"] == "validation_failed"

    # Existing state still intact
    r = client.get("/deployments/d1", headers=auth("tok-t1"))
    assert r.status_code == 200


def test_check_order_and_auth(client_and_db):
    client, _, _ = client_and_db
    reset_default(client)

    # 1. Token checked before role/path/body/idempotency
    r = client.post("/deployments/bad id!/scans", headers={"Authorization": "tok-scan"}, json={"bad": 1})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"

    # 2. Role checked before path/body
    r = client.post("/deployments/nonexistent/scans", headers=auth("tok-feed", "k1"), json={})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"

    r = client.get("/deployments/nonexistent", headers=auth("tok-feed"))
    assert r.status_code == 403

    r = client.get("/exposures?deployment_id=nonexistent", headers=auth("tok-scan"))
    assert r.status_code == 403

    # 3. Path id checked before body and idempotency
    r = client.post("/deployments/nonexistent/scans", headers=auth("tok-scan", "k-scan"), json={"not": "valid"})
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"

    r = client.post("/deployments/bad id/scans", headers=auth("tok-scan", "k-scan"), json={"not": "valid"})
    assert r.status_code == 422

    # Another team's deployment is 404 to team, not 403
    r = client.get("/deployments/d2", headers=auth("tok-t1"))
    assert r.status_code == 404

    # 4. Body checked before repeated key
    assert client.post("/releases", headers=auth("tok-feed", "k-rel"), json={"package": "libz", "version": "1.0.0", "day": 2}).status_code == 201
    r = client.post("/releases", headers=auth("tok-feed", "k-rel"), json={"package": "libz", "version": "bad", "day": 2})
    assert r.status_code == 422

    # 5. Repeated key checked before stale_time
    r = client.post("/releases", headers=auth("tok-feed", "k-rel"), json={"package": "libz", "version": "1.0.0", "day": 2})
    assert r.status_code == 201
    r = client.post("/releases", headers=auth("tok-feed", "k-rel"), json={"package": "libz", "version": "1.0.1", "day": 2})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "idempotency_key_reuse"

    # 6. stale_time checked before state (e.g. already_released)
    r = client.post("/releases", headers=auth("tok-feed", "k-stale"), json={"package": "libz", "version": "1.0.0", "day": 1})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "stale_time"
    # Retry of stale_time refusal returns stale_time again even if day advances
    assert client.post("/releases", headers=auth("tok-feed", "k-adv"), json={"package": "libz", "version": "2.0.0", "day": 5}).status_code == 201
    r = client.post("/releases", headers=auth("tok-feed", "k-stale"), json={"package": "libz", "version": "1.0.0", "day": 1})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "stale_time"


def test_versions_ranges_and_strict_validation(client_and_db):
    client, _, _ = client_and_db
    reset_default(client)

    # Trailing newline, leading zeroes, >9 digits, wrong types, extra fields all 422
    bad_releases = [
        {"package": "libz\n", "version": "1.0.0", "day": 0},
        {"package": "libz", "version": "01.0.0", "day": 0},
        {"package": "libz", "version": "1.0.0\n", "day": 0},
        {"package": "libz", "version": "1000000000.0.0", "day": 0},
        {"package": "libz", "version": "1.0.0", "day": True},
        {"package": "libz", "version": "1.0.0", "day": "0"},
        {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
    ]
    for i, b in enumerate(bad_releases):
        r = client.post("/releases", headers=auth("tok-feed", f"bad-{i}"), json=b)
        assert r.status_code == 422, f"failed for {b}: {r.text}"

    # Version numeric comparison: 1.10.0 > 1.9.0
    assert client.post("/releases", headers=auth("tok-feed", "r1"), json={"package": "libz", "version": "1.9.0", "day": 0}).status_code == 201
    assert client.post("/releases", headers=auth("tok-feed", "r2"), json={"package": "libz", "version": "1.10.0", "day": 0}).status_code == 201

    # Advisory with introduced >= fixed is 422; missing introduced key is 422; null introduced allowed
    r = client.post(
        "/advisories",
        headers=auth("tok-feed", "a-bad1"),
        json={
            "advisory_id": "A-bad",
            "package": "libz",
            "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}],
            "severity": 50,
            "likelihood": 500,
            "day": 0,
        },
    )
    assert r.status_code == 422

    r = client.post(
        "/advisories",
        headers=auth("tok-feed", "a-bad2"),
        json={
            "advisory_id": "A-bad2",
            "package": "libz",
            "ranges": [{"fixed": "1.10.0"}],
            "severity": 50,
            "likelihood": 500,
            "day": 0,
        },
    )
    assert r.status_code == 422

    r = client.post(
        "/advisories",
        headers=auth("tok-feed", "a-good"),
        json={
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.10.0"}],
            "severity": 75,
            "likelihood": 120,
            "day": 0,
        },
    )
    assert r.status_code == 201

    # GET /advisories/{id} ops only
    assert client.get("/advisories/A1", headers=auth("tok-feed")).status_code == 403
    assert client.get("/advisories/A1", headers=auth("tok-ops")).status_code == 200
    assert client.get("/advisories/missing", headers=auth("tok-ops")).status_code == 404


def test_tokens_rotation_and_retired_tokens(client_and_db):
    client, _, _ = client_and_db
    reset_default(client)

    # Bad token requests
    for i, b in enumerate([
        {"team_id": "t1", "role": "feed", "token": "new1", "day": 0},
        {"token": "new1", "day": 0},
        {"role": "ops", "token": "new1", "day": 0},
        {"role": "team", "token": "new1", "day": 0},
    ]):
        r = client.post("/tokens", headers=auth("tok-ops", f"tk-bad-{i}"), json=b)
        assert r.status_code == 422

    # Rotate feed token
    r = client.post("/tokens", headers=auth("tok-ops", "tk-feed"), json={"role": "feed", "token": "tok-feed-2", "day": 1})
    assert r.status_code == 200
    assert r.json() == {"token": {"role": "feed", "day": 1}}

    # Old token unknown, new token works
    assert client.post("/releases", headers=auth("tok-feed", "rel1"), json={"package": "libz", "version": "1.0.0", "day": 1}).status_code == 401
    assert client.post("/releases", headers=auth("tok-feed-2", "rel1"), json={"package": "libz", "version": "1.0.0", "day": 1}).status_code == 201

    # Reusing previously held token is 409 token_taken
    r = client.post("/tokens", headers=auth("tok-ops", "tk-reuse"), json={"team_id": "t1", "token": "tok-feed", "day": 1})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "token_taken"

    # Rotate team token and verify idempotency key stays scoped to caller
    r = client.post("/tokens", headers=auth("tok-ops", "tk-t1"), json={"team_id": "t1", "token": "tok-t1-new", "day": 2})
    assert r.status_code == 200
    assert r.json() == {"token": {"team_id": "t1", "day": 2}}
    assert client.get("/deployments/d1", headers=auth("tok-t1")).status_code == 401
    assert client.get("/deployments/d1", headers=auth("tok-t1-new")).status_code == 200

    # Feed retries "rel1" with new token -> still returns 201 replay
    r = client.post("/releases", headers=auth("tok-feed-2", "rel1"), json={"package": "libz", "version": "1.0.0", "day": 1})
    assert r.status_code == 201


def test_exposures_lifecycle_pagination_and_changes(client_and_db):
    client, _, _ = client_and_db
    reset_default(client)

    for i, ver in enumerate(["1.0.0", "1.1.0", "1.2.0"]):
        assert client.post("/releases", headers=auth("tok-feed", f"r-{i}"), json={"package": "libz", "version": ver, "day": 0}).status_code == 201
    assert client.post("/releases", headers=auth("tok-feed", "r-ssl"), json={"package": "openssl", "version": "3.0.0", "day": 0}).status_code == 201

    # Duplicate package name in scan (even with different version) -> 422
    r = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scan", "s-dup"),
        json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.1.0"}]},
    )
    assert r.status_code == 422

    # Scan d1 with libz 1.0.0 on day 4
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scan", "s1"),
        json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    # Publish A1 on day 5: exposure opens with opened_day=5, fix_by=5+30=35
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "a1"),
        json={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 100, "day": 5},
    ).status_code == 201

    # On day 10, scan d1 with libz 1.1.0 (STILL inside A1 range) + openssl 3.0.0.
    # Exposure A1 MUST keep opened_day=5 and fix_by=35!
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scan", "s2"),
        json={"day": 10, "packages": [{"package": "libz", "version": "1.1.0"}, {"package": "openssl", "version": "3.0.0"}]},
    ).status_code == 200

    exps = client.get("/exposures", headers=auth("tok-t1")).json()["exposures"]
    assert len(exps) == 1
    assert exps[0]["opened_day"] == 5
    assert exps[0]["fix_by"] == 35
    assert exps[0]["version"] == "1.1.0"

    # Change deployment criticality on day 12: must NOT change fix_by
    assert client.post(
        "/deployments/d1/changes",
        headers=auth("tok-ops", "c1"),
        json={"day": 12, "criticality": 5},
    ).status_code == 200
    exps = client.get("/exposures", headers=auth("tok-t1")).json()["exposures"]
    assert exps[0]["fix_by"] == 35

    # Close A1 on day 14 by upgrading to 1.2.0, then reopen on day 15 by downgrading to 1.0.0
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scan", "s3"),
        json={"day": 14, "packages": [{"package": "libz", "version": "1.2.0"}]},
    ).status_code == 200
    assert client.get("/exposures", headers=auth("tok-t1")).json()["exposures"] == []

    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scan", "s4"),
        json={"day": 15, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    exps = client.get("/exposures", headers=auth("tok-t1")).json()["exposures"]
    assert len(exps) == 1
    assert exps[0]["opened_day"] == 15
    assert exps[0]["fix_by"] == 45

    # Test pagination `after` cursor even when cursor item was closed
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "a2"),
        json={"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 95, "likelihood": 200, "day": 15},
    ).status_code == 201
    # Exposures are (d1, A1) and (d1, A2). Cursor "d1/A0" (not an open exposure!) should still return both!
    r = client.get("/exposures?after=d1/A0&limit=1", headers=auth("tok-ops"))
    assert r.status_code == 200
    assert r.json()["has_more"] is True
    assert [e["advisory_id"] for e in r.json()["exposures"]] == ["A1"]


def test_plans_summary_export_import_and_crash_restart(client_and_db):
    client, main_mod, db_path = client_and_db
    reset_default(client)

    for i, ver in enumerate(["1.0.0", "1.1.0", "1.2.0"]):
        assert client.post("/releases", headers=auth("tok-feed", f"r-{i}"), json={"package": "libz", "version": ver, "day": 0}).status_code == 201
    # Two advisories on libz: A1 fixed at 1.1.0 (sev 0!), A2 fixed at 1.2.0 (sev 50)
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "a1"),
        json={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 0, "likelihood": 10, "day": 0},
    ).status_code == 201
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "a2"),
        json={"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50, "likelihood": 10, "day": 0},
    ).status_code == 201

    assert client.post("/deployments/d1/scans", headers=auth("tok-scan", "s1"), json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200
    assert client.post("/deployments/d2/scans", headers=auth("tok-scan", "s2"), json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200

    # Day 0: d1 windows [0, 3], d2 windows [1, 4]. Only d1 is in window!
    # Plan upgrades d1 to 1.2.0 (closes both A1 and A2)
    r = client.post("/plans", headers=auth("tok-ops", "p0"), json={"day": 0, "slots": 5})
    assert r.status_code == 201
    assert r.json()["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]

    # Re-planning day 0 -> 409 already_planned
    r = client.post("/plans", headers=auth("tok-ops", "p0-dup"), json={"day": 0, "slots": 1})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_planned"

    # Export state
    exported = client.get("/_test/export").json()

    # A non-ASCII digest must be rejected as validation, without changing state.
    invalid_digest = dict(exported)
    invalid_digest["digest"] = "\u00e9"
    r = client.post("/_test/import", json=invalid_digest)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"
    assert client.get("/summary", headers=auth("tok-ops")).json()["open_exposures"] == 4

    # Simulate abrupt restart: close SQLite and re-instantiate Storage from disk!
    from exposure.storage import Storage

    main_mod.storage.close()
    main_mod.storage = Storage(str(db_path))

    # Every committed response stays true after restart!
    assert client.get("/summary", headers=auth("tok-ops")).json()["open_exposures"] == 4
    # Idempotency replay survives restart
    r = client.post("/plans", headers=auth("tok-ops", "p0"), json={"day": 0, "slots": 5})
    assert r.status_code == 201
    assert r.json()["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]
    # Refusal idempotency survives restart
    r = client.post("/plans", headers=auth("tok-ops", "p0-dup"), json={"day": 0, "slots": 1})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_planned"

    # Invalid import returns 422 and changes nothing
    assert client.post("/_test/import", json={"bogus": 1}).status_code == 422
    assert client.get("/summary", headers=auth("tok-ops")).json()["open_exposures"] == 4

    # Inconsistent import (open_exposures cleared while exposures hold) returns 422 and changes nothing
    tampered = dict(exported)
    tampered["open_exposures"] = []
    r = client.post("/_test/import", json=tampered)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"
    assert client.get("/summary", headers=auth("tok-ops")).json()["open_exposures"] == 4

    # Reset and import exported state restores everything
    reset_default(client)
    assert client.get("/summary", headers=auth("tok-ops")).json()["open_exposures"] == 0
    assert client.post("/_test/import", json=exported).status_code == 204
    assert client.get("/summary", headers=auth("tok-ops")).json()["open_exposures"] == 4
