"""Self-check tests derived from the specification."""
from __future__ import annotations
import json
import pytest
import httpx
from typing import Generator


BASE_URL = "http://localhost:8080"


@pytest.fixture(scope="session")
def client() -> Generator[httpx.Client, None, None]:
    with httpx.Client(base_url=BASE_URL, timeout=10.0) as c:
        yield c


@pytest.fixture(scope="function", autouse=True)
def reset_state(client: httpx.Client):
    """Reset state before each test."""
    reset_body = {
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }
    r = client.post("/_test/reset", json=reset_body)
    assert r.status_code == 204, f"Reset failed: {r.text}"
    yield


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def idempotency_key(key: str) -> dict:
    return {"Idempotency-Key": key}


# --- Health ---
def test_health(client: httpx.Client):
    r = client.get("/health")
    assert r.status_code == 200


# --- Authentication ---
def test_missing_token(client: httpx.Client):
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"


def test_unknown_token(client: httpx.Client):
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                    headers=auth_header("unknown"))
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"


def test_wrong_role(client: httpx.Client):
    # Team token cannot call feed endpoint
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                    headers=auth_header("team-token-1"))
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"


# --- Idempotency ---
def test_idempotency_required(client: httpx.Client):
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                    headers=auth_header("feed-token"))
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"


def test_idempotency_repeat_returns_same_response(client: httpx.Client):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    headers = auth_header("feed-token") | idempotency_key("key-1")
    r1 = client.post("/releases", json=body, headers=headers)
    assert r1.status_code == 201
    r2 = client.post("/releases", json=body, headers=headers)
    assert r2.status_code == 201
    assert r2.json() == r1.json()


def test_idempotency_key_reuse_different_body(client: httpx.Client):
    headers = auth_header("feed-token") | idempotency_key("key-2")
    r1 = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0}, headers=headers)
    assert r1.status_code == 201
    r2 = client.post("/releases", json={"package": "libz", "version": "1.0.1", "day": 0}, headers=headers)
    assert r2.status_code == 409
    assert r2.json()["error"]["code"] == "idempotency_key_reuse"


def test_idempotency_key_reuse_different_path(client: httpx.Client):
    headers = auth_header("feed-token") | idempotency_key("key-3")
    r1 = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0}, headers=headers)
    assert r1.status_code == 201
    r2 = client.post("/advisories", json={"advisory_id": "A1", "package": "libz",
                                          "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                          "severity": 50, "likelihood": 100, "day": 0}, headers=headers)
    assert r2.status_code == 409
    assert r2.json()["error"]["code"] == "idempotency_key_reuse"


def test_idempotency_retry_after_refusal(client: httpx.Client):
    # First request fails (unknown release)
    headers = auth_header("scanner-token") | idempotency_key("key-4")
    r1 = client.post("/deployments/d1/scans", json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                     headers=headers)
    assert r1.status_code == 409
    # Retry with same key and body should return same refusal
    r2 = client.post("/deployments/d1/scans", json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                     headers=headers)
    assert r2.status_code == 409
    assert r2.json() == r1.json()


# --- Day validation ---
def test_stale_time_refused(client: httpx.Client):
    # First request at day 5
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 5},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    # Request at day 3 should be refused
    r = client.post("/releases", json={"package": "liba", "version": "1.0.0", "day": 3},
                    headers=auth_header("feed-token") | idempotency_key("k2"))
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "stale_time"


def test_day_advances_on_success(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 5},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    # Day 5 accepted, now day 4 should be refused
    r = client.post("/releases", json={"package": "liba", "version": "1.0.0", "day": 4},
                    headers=auth_header("feed-token") | idempotency_key("k2"))
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "stale_time"


def test_day_does_not_advance_on_failure(client: httpx.Client):
    # Failed request at day 5 (validation error)
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 5},
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    # Missing package field
    r = client.post("/releases", json={"version": "1.0.0", "day": 5},
                    headers=auth_header("feed-token") | idempotency_key("k2"))
    assert r.status_code == 422
    # Day 5 should still be acceptable
    r = client.post("/releases", json={"package": "liba", "version": "1.0.0", "day": 5},
                    headers=auth_header("feed-token") | idempotency_key("k3"))
    assert r.status_code == 201


# --- Validation ---
def test_invalid_package_name(client: httpx.Client):
    r = client.post("/releases", json={"package": "LibZ", "version": "1.0.0", "day": 0},
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"


def test_invalid_version_format(client: httpx.Client):
    r = client.post("/releases", json={"package": "libz", "version": "1.0", "day": 0},
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"


def test_version_leading_zero(client: httpx.Client):
    r = client.post("/releases", json={"package": "libz", "version": "01.0.0", "day": 0},
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 422


def test_unknown_field_rejected(client: httpx.Client):
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0, "extra": "field"},
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"


# --- Releases ---
def test_release_creates_package(client: httpx.Client):
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 201
    assert r.json()["release"]["package"] == "libz"
    assert r.json()["release"]["version"] == "1.0.0"


def test_duplicate_release_refused(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 1},
                    headers=auth_header("feed-token") | idempotency_key("k2"))
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_released"


# --- Advisories ---
def test_advisory_creation(client: httpx.Client):
    body = {
        "advisory_id": "A1",
        "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75,
        "likelihood": 120,
        "day": 3,
    }
    r = client.post("/advisories", json=body,
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 201
    assert r.json()["advisory"]["advisory_id"] == "A1"
    assert r.json()["advisory"]["exploited_day"] is None


def test_advisory_package_need_not_exist(client: httpx.Client):
    body = {
        "advisory_id": "A2",
        "package": "nonexistent",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 50,
        "likelihood": 100,
        "day": 1,
    }
    r = client.post("/advisories", json=body,
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 201


def test_duplicate_advisory_id_refused(client: httpx.Client):
    body = {
        "advisory_id": "A1",
        "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 50,
        "likelihood": 100,
        "day": 1,
    }
    client.post("/advisories", json=body,
                headers=auth_header("feed-token") | idempotency_key("k1"))
    r = client.post("/advisories", json=body,
                    headers=auth_header("feed-token") | idempotency_key("k2"))
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_exists"


def test_advisory_range_order(client: httpx.Client):
    body = {
        "advisory_id": "A3",
        "package": "libz",
        "ranges": [{"introduced": "1.2.0", "fixed": "1.0.0"}],  # wrong order
        "severity": 50,
        "likelihood": 100,
        "day": 1,
    }
    r = client.post("/advisories", json=body,
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 422


def test_mark_exploited(client: httpx.Client):
    body = {
        "advisory_id": "A1",
        "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75,
        "likelihood": 120,
        "day": 3,
    }
    client.post("/advisories", json=body,
                headers=auth_header("feed-token") | idempotency_key("k1"))
    r = client.post("/advisories/A1/exploited", json={"day": 9},
                    headers=auth_header("feed-token") | idempotency_key("k2"))
    assert r.status_code == 200
    assert r.json()["advisory"]["exploited_day"] == 9


def test_mark_exploited_twice_refused(client: httpx.Client):
    body = {
        "advisory_id": "A1",
        "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75,
        "likelihood": 120,
        "day": 3,
    }
    client.post("/advisories", json=body,
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories/A1/exploited", json={"day": 9},
                headers=auth_header("feed-token") | idempotency_key("k2"))
    r = client.post("/advisories/A1/exploited", json={"day": 10},
                    headers=auth_header("feed-token") | idempotency_key("k3"))
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_exploited"


# --- Deployments and Scans ---
def test_scan_replaces_packages(client: httpx.Client):
    # First release
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/releases", json={"package": "libz", "version": "1.1.0", "day": 1},
                headers=auth_header("feed-token") | idempotency_key("k2"))

    # First scan
    r = client.post("/deployments/d1/scans", json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    headers=auth_header("scanner-token") | idempotency_key("k3"))
    assert r.status_code == 200
    assert r.json()["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert r.json()["deployment"]["last_scan_day"] == 2

    # Second scan replaces
    r = client.post("/deployments/d1/scans", json={"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]},
                    headers=auth_header("scanner-token") | idempotency_key("k4"))
    assert r.status_code == 200
    assert r.json()["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]


def test_scan_unknown_release_refused(client: httpx.Client):
    r = client.post("/deployments/d1/scans", json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    headers=auth_header("scanner-token") | idempotency_key("k1"))
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "unknown_release"


def test_scan_duplicate_package_refused(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    r = client.post("/deployments/d1/scans", json={"day": 1, "packages": [
        {"package": "libz", "version": "1.0.0"},
        {"package": "libz", "version": "1.0.0"},
    ]}, headers=auth_header("scanner-token") | idempotency_key("k2"))
    assert r.status_code == 422


def test_get_deployment_team_sees_own(client: httpx.Client):
    r = client.get("/deployments/d1", headers=auth_header("team-token-1"))
    assert r.status_code == 200
    assert r.json()["deployment"]["deployment_id"] == "d1"


def test_get_deployment_team_not_see_others(client: httpx.Client):
    # Need to create another team and deployment first
    client.post("/_test/reset", json={
        "teams": [
            {"team_id": "t1", "token": "team-token-1"},
            {"team_id": "t2", "token": "team-token-2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0, 3]},
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    })
    r = client.get("/deployments/d2", headers=auth_header("team-token-1"))
    assert r.status_code == 404


def test_get_deployment_ops_sees_all(client: httpx.Client):
    r = client.get("/deployments/d1", headers=auth_header("ops-token"))
    assert r.status_code == 200


# --- Deployment Changes ---
def test_change_deployment_criticality(client: httpx.Client):
    r = client.post("/deployments/d1/changes", json={"day": 5, "criticality": 5},
                    headers=auth_header("ops-token") | idempotency_key("k1"))
    assert r.status_code == 200
    assert r.json()["deployment"]["criticality"] == 5


def test_change_deployment_windows(client: httpx.Client):
    r = client.post("/deployments/d1/changes", json={"day": 5, "windows": [1, 4]},
                    headers=auth_header("ops-token") | idempotency_key("k1"))
    assert r.status_code == 200
    assert r.json()["deployment"]["windows"] == [1, 4]


def test_change_requires_at_least_one_field(client: httpx.Client):
    r = client.post("/deployments/d1/changes", json={"day": 5},
                    headers=auth_header("ops-token") | idempotency_key("k1"))
    assert r.status_code == 422


def test_change_does_not_move_fix_by(client: httpx.Client):
    # Setup: release, advisory, scan
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))

    # Get exposure fix_by before change
    r = client.get("/exposures", headers=auth_header("ops-token"))
    fix_by_before = r.json()["exposures"][0]["fix_by"]

    # Change deployment
    client.post("/deployments/d1/changes", json={"day": 10, "criticality": 5},
                headers=auth_header("ops-token") | idempotency_key("k4"))

    # Fix-by should be unchanged
    r = client.get("/exposures", headers=auth_header("ops-token"))
    fix_by_after = r.json()["exposures"][0]["fix_by"]
    assert fix_by_after == fix_by_before


# --- Tokens ---
def test_rotate_token(client: httpx.Client):
    r = client.post("/tokens", json={"team_id": "t1", "token": "new-token", "day": 10},
                    headers=auth_header("ops-token") | idempotency_key("k1"))
    assert r.status_code == 200
    # Old token should not work
    r = client.get("/deployments/d1", headers=auth_header("team-token-1"))
    assert r.status_code == 401
    # New token should work
    r = client.get("/deployments/d1", headers=auth_header("new-token"))
    assert r.status_code == 200


def test_rotate_token_taken(client: httpx.Client):
    r = client.post("/tokens", json={"team_id": "t1", "token": "feed-token", "day": 10},
                    headers=auth_header("ops-token") | idempotency_key("k1"))
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "token_taken"


def test_rotate_token_unknown_team(client: httpx.Client):
    r = client.post("/tokens", json={"team_id": "unknown", "token": "new-token", "day": 10},
                    headers=auth_header("ops-token") | idempotency_key("k1"))
    assert r.status_code == 404


def test_rotate_feed_token(client: httpx.Client):
    r = client.post("/tokens", json={"role": "feed", "token": "new-feed", "day": 10},
                    headers=auth_header("ops-token") | idempotency_key("k1"))
    assert r.status_code == 200
    # Old feed token should not work
    r = client.post("/releases", json={"package": "liba", "version": "1.0.0", "day": 11},
                    headers=auth_header("feed-token") | idempotency_key("k2"))
    assert r.status_code == 401
    # New feed token should work
    r = client.post("/releases", json={"package": "liba", "version": "1.0.0", "day": 11},
                    headers=auth_header("new-feed") | idempotency_key("k3"))
    assert r.status_code == 201


# --- Exposures ---
def test_exposure_opens_on_scan(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.status_code == 200
    exposures = r.json()["exposures"]
    assert len(exposures) == 1
    exp = exposures[0]
    assert exp["deployment_id"] == "d1"
    assert exp["advisory_id"] == "A1"
    assert exp["package"] == "libz"
    assert exp["version"] == "1.0.0"
    assert exp["opened_day"] == 4
    assert exp["fix_by"] == 34  # 4 + 30 (severity 75 -> +30)
    assert exp["exploited"] is False
    assert exp["overdue"] is False


def test_exposure_opens_on_advisory_publication(client: httpx.Client):
    # Scan first, then advisory
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/deployments/d1/scans", json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k2"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 5
    }, headers=auth_header("feed-token") | idempotency_key("k3"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    exposures = r.json()["exposures"]
    assert len(exposures) == 1
    assert exposures[0]["opened_day"] == 5  # advisory published at day 5


def test_exposure_closes_when_version_out_of_range(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/releases", json={"package": "libz", "version": "1.2.0", "day": 1},
                headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k3"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k4"))

    # Exposure exists
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 1

    # Upgrade scan to fixed version
    client.post("/deployments/d1/scans", json={"day": 6, "packages": [{"package": "libz", "version": "1.2.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k5"))

    # Exposure should be closed
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 0


def test_exposure_fix_by_calculation(client: httpx.Client):
    # severity >= 90: +7
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 90, "likelihood": 100, "day": 5
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.json()["exposures"][0]["fix_by"] == 12  # 5 + 7

    # severity 70-89: +30
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k4"))
    client.post("/advisories", json={
        "advisory_id": "A2", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 70, "likelihood": 100, "day": 5
    }, headers=auth_header("feed-token") | idempotency_key("k5"))
    client.post("/deployments/d1/scans", json={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k6"))
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.json()["exposures"][0]["fix_by"] == 35  # 5 + 30

    # severity 40-69: +90
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k7"))
    client.post("/advisories", json={
        "advisory_id": "A3", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 40, "likelihood": 100, "day": 5
    }, headers=auth_header("feed-token") | idempotency_key("k8"))
    client.post("/deployments/d1/scans", json={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k9"))
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.json()["exposures"][0]["fix_by"] == 95  # 5 + 90

    # severity < 40: +180
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k10"))
    client.post("/advisories", json={
        "advisory_id": "A4", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 39, "likelihood": 100, "day": 5
    }, headers=auth_header("feed-token") | idempotency_key("k11"))
    client.post("/deployments/d1/scans", json={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k12"))
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.json()["exposures"][0]["fix_by"] == 185  # 5 + 180


def test_exposure_exploited_flag(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.json()["exposures"][0]["exploited"] is False

    client.post("/advisories/A1/exploited", json={"day": 9},
                headers=auth_header("feed-token") | idempotency_key("k4"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.json()["exposures"][0]["exploited"] is True


def test_exposure_overdue_flag(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))

    # Day 4, fix_by = 34, not overdue
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.json()["exposures"][0]["overdue"] is False

    # Advance day to 35 (by making a request at day 35)
    client.post("/releases", json={"package": "liba", "version": "1.0.0", "day": 35},
                headers=auth_header("feed-token") | idempotency_key("k4"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert r.json()["exposures"][0]["overdue"] is True


def test_exposure_pagination(client: httpx.Client):
    # Create multiple exposures
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        ],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))
    client.post("/deployments/d2/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k4"))

    r = client.get("/exposures", headers=auth_header("ops-token"), params={"limit": 1})
    assert r.status_code == 200
    data = r.json()
    assert len(data["exposures"]) == 1
    assert data["has_more"] is True

    # Use after cursor
    after = f"{data['exposures'][0]['deployment_id']}/{data['exposures'][0]['advisory_id']}"
    r = client.get("/exposures", headers=auth_header("ops-token"), params={"limit": 1, "after": after})
    assert len(r.json()["exposures"]) == 1


def test_exposure_filter_by_deployment(client: httpx.Client):
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        ],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))
    client.post("/deployments/d2/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k4"))

    r = client.get("/exposures", headers=auth_header("ops-token"), params={"deployment_id": "d1"})
    assert len(r.json()["exposures"]) == 1
    assert r.json()["exposures"][0]["deployment_id"] == "d1"


def test_exposure_team_sees_only_own(client: httpx.Client):
    client.post("/_test/reset", json={
        "teams": [
            {"team_id": "t1", "token": "team-token-1"},
            {"team_id": "t2", "token": "team-token-2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0, 3]},
        ],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))
    client.post("/deployments/d2/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k4"))

    r = client.get("/exposures", headers=auth_header("team-token-1"))
    assert len(r.json()["exposures"]) == 1
    assert r.json()["exposures"][0]["deployment_id"] == "d1"


# --- Plans ---
def test_plan_generation(client: httpx.Client):
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/releases", json={"package": "libz", "version": "1.2.0", "day": 1},
                headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k3"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k4"))

    # Plan on day 7 (window 0), slots=1
    r = client.post("/plans", json={"day": 7, "slots": 1},
                    headers=auth_header("ops-token") | idempotency_key("k5"))
    assert r.status_code == 201
    assert len(r.json()["plan"]["upgrades"]) == 1
    assert r.json()["plan"]["upgrades"][0]["deployment_id"] == "d1"
    assert r.json()["plan"]["upgrades"][0]["package"] == "libz"
    assert r.json()["plan"]["upgrades"][0]["version"] == "1.2.0"


def test_plan_one_per_deployment_package(client: httpx.Client):
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/releases", json={"package": "libz", "version": "1.1.0", "day": 1},
                headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/releases", json={"package": "libz", "version": "1.2.0", "day": 2},
                headers=auth_header("feed-token") | idempotency_key("k3"))
    client.post("/releases", json={"package": "libz", "version": "2.0.0", "day": 2},
                headers=auth_header("feed-token") | idempotency_key("k7"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k4"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k5"))

    r = client.post("/plans", json={"day": 7, "slots": 10},
                    headers=auth_header("ops-token") | idempotency_key("k6"))
    # Should only have one upgrade for d1/libz
    assert len(r.json()["plan"]["upgrades"]) == 1


def test_plan_only_deployments_in_window(client: httpx.Client):
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},  # day 7 % 7 = 0
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [1]},  # day 7 % 7 = 0, not in window
        ],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/releases", json={"package": "libz", "version": "1.2.0", "day": 1},
                headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k3"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k4"))
    client.post("/deployments/d2/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k5"))

    r = client.post("/plans", json={"day": 7, "slots": 10},
                    headers=auth_header("ops-token") | idempotency_key("k6"))
    upgrades = r.json()["plan"]["upgrades"]
    assert len(upgrades) == 1
    assert upgrades[0]["deployment_id"] == "d1"


def test_plan_duplicate_day_refused(client: httpx.Client):
    client.post("/plans", json={"day": 7, "slots": 1},
                headers=auth_header("ops-token") | idempotency_key("k1"))
    r = client.post("/plans", json={"day": 7, "slots": 2},
                    headers=auth_header("ops-token") | idempotency_key("k2"))
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_planned"


def test_plan_slots_limit(client: httpx.Client):
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0]},
        ],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/releases", json={"package": "libz", "version": "1.2.0", "day": 1},
                headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k3"))
    for d in ["d1", "d2", "d3"]:
        client.post(f"/deployments/{d}/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    headers=auth_header("scanner-token") | idempotency_key(f"k{d}"))

    r = client.post("/plans", json={"day": 7, "slots": 2},
                    headers=auth_header("ops-token") | idempotency_key("k4"))
    assert len(r.json()["plan"]["upgrades"]) == 2


# --- Summary ---
def test_summary(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))

    r = client.get("/summary", headers=auth_header("ops-token"))
    assert r.status_code == 200
    data = r.json()
    assert data["day"] == 4
    assert data["open_exposures"] == 1
    assert data["overdue"] == 0
    assert data["exploited_open"] == 0
    assert data["risk"] > 0


def test_summary_only_ops(client: httpx.Client):
    r = client.get("/summary", headers=auth_header("team-token-1"))
    assert r.status_code == 403


# --- State Transfer ---
def test_export_import(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))

    r = client.get("/_test/export")
    assert r.status_code == 200
    exported = r.json()

    # Reset and import
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    r = client.post("/_test/import", json=exported)
    assert r.status_code == 204

    # Verify state restored
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 1
    assert r.json()["exposures"][0]["advisory_id"] == "A1"


def test_import_invalid_data(client: httpx.Client):
    r = client.post("/_test/import", json={"invalid": "data"})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"


# --- Version Comparison ---
def test_version_comparison(client: httpx.Client):
    # 1.10.0 > 1.9.0
    client.post("/releases", json={"package": "libz", "version": "1.9.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/releases", json={"package": "libz", "version": "1.10.0", "day": 1},
                headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.10.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k3"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.9.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k4"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 1

# 1.10.0 is the exclusive fixed bound, so scanning it closes the exposure.
    client.post("/deployments/d1/scans", json={"day": 5, "packages": [{"package": "libz", "version": "1.10.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k5"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 0

    # Upgrade to 1.11.0 should close
    client.post("/releases", json={"package": "libz", "version": "1.11.0", "day": 6},
                headers=auth_header("feed-token") | idempotency_key("k6"))
    client.post("/deployments/d1/scans", json={"day": 7, "packages": [{"package": "libz", "version": "1.11.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k7"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 0


# --- Edge Cases ---
def test_empty_scan(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/deployments/d1/scans", json={"day": 1, "packages": []},
                headers=auth_header("scanner-token") | idempotency_key("k2"))

    r = client.get("/deployments/d1", headers=auth_header("ops-token"))
    assert r.json()["deployment"]["packages"] == []


def test_multiple_ranges_in_advisory(client: httpx.Client):
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/releases", json={"package": "libz", "version": "2.0.0", "day": 1},
                headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/releases", json={"package": "libz", "version": "1.5.0", "day": 2},
                headers=auth_header("feed-token") | idempotency_key("k5"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [
            {"introduced": "1.0.0", "fixed": "1.5.0"},
            {"introduced": "2.0.0", "fixed": "2.1.0"},
        ],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k3"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k4"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 1

    # Version 1.5.0 should not be exposed (fixed at 1.5.0, exclusive)
    client.post("/deployments/d1/scans", json={"day": 5, "packages": [{"package": "libz", "version": "1.5.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k5"))
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 0

    # Version 2.0.0 should be exposed (second range)
    client.post("/deployments/d1/scans", json={"day": 6, "packages": [{"package": "libz", "version": "2.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k6"))
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 1


def test_null_range_bounds(client: httpx.Client):
    # introduced=null means all versions up to fixed
    # fixed=null means all versions from introduced
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.5.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))

    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 1

    # Version 0.5.0 should also be exposed (introduced is null)
    client.post("/releases", json={"package": "libz", "version": "0.5.0", "day": 5},
                headers=auth_header("feed-token") | idempotency_key("k4"))
    client.post("/deployments/d1/scans", json={"day": 6, "packages": [{"package": "libz", "version": "0.5.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k5"))
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 1


def test_restart_persists_state(client: httpx.Client):
    """Test that state survives export/import (simulating restart)."""
    client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                headers=auth_header("feed-token") | idempotency_key("k1"))
    client.post("/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 3
    }, headers=auth_header("feed-token") | idempotency_key("k2"))
    client.post("/deployments/d1/scans", json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=auth_header("scanner-token") | idempotency_key("k3"))

    # Export state
    r = client.get("/_test/export")
    exported = r.json()

    # Simulate restart by importing into fresh state
    client.post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    })
    client.post("/_test/import", json=exported)

    # Verify idempotency keys persist
    r = client.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                    headers=auth_header("feed-token") | idempotency_key("k1"))
    assert r.status_code == 201  # Should return same response

    # Verify exposures persist
    r = client.get("/exposures", headers=auth_header("ops-token"))
    assert len(r.json()["exposures"]) == 1
    assert r.json()["exposures"][0]["advisory_id"] == "A1"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])