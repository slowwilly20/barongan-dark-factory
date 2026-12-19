"""Stage 2 ecosystem, planning, persistence, and dashboard checks."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from exposure.models import version_compare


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


def auth(token: str, key: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if key is not None:
        headers["Idempotency-Key"] = key
    return headers


def reset(client: TestClient) -> None:
    response = client.post(
        "/_test/reset",
        json={
            "teams": [
                {"team_id": "t1", "token": "team-1"},
                {"team_id": "t2", "token": "team-2"},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 2]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1, 2]},
                {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [1, 2]},
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        },
    )
    assert response.status_code == 204


def test_ecosystem_version_orders_and_validation():
    assert version_compare("1.2.3-rc.2", "1.2.3-rc.10", "wren") < 0
    assert version_compare("1.2.3-beta", "1.2.3-1", "wren") < 0
    assert version_compare("1.2.3+build.1", "1.2.3+build.2", "wren") == 0
    assert version_compare("1.2.3", "1.2.3-rc.9", "wren") > 0

    assert version_compare("1.2", "1.2.0.0", "heron") == 0
    assert version_compare("2.0.dev1", "2.0a1", "heron") < 0
    assert version_compare("2.0a1", "2.0b1", "heron") < 0
    assert version_compare("2.0b1", "2.0rc1", "heron") < 0
    assert version_compare("2.0rc1", "2.0", "heron") < 0
    assert version_compare("2.0", "2.0.post1", "heron") < 0
    assert version_compare("1!0.3", "9.9.9", "heron") > 0

    assert version_compare("1.2", "1.10", "crane") < 0
    assert version_compare("1.0~rc1", "1.0", "crane") < 0
    assert version_compare("1.2-02", "1.2-2", "crane") == 0
    assert version_compare("2:0.1", "1:9.9", "crane") > 0

    for version, ecosystem in [
        ("01.0.0", "wren"),
        ("1.0.0-01", "wren"),
        ("2.0.post01", "heron"),
        ("letters1", "crane"),
        ("1.0000000000", "crane"),
        ("1.0.0" * 20, "plain"),
    ]:
        with pytest.raises(ValueError):
            version_compare(version, version, ecosystem)


def test_ecosystem_scans_yanks_shared_slots_freezes_and_restart(client_and_db):
    client, main_mod, db_path = client_and_db
    reset(client)

    releases = [
        ("wren", "1.0.0"),
        ("wren", "2.0.0"),
        ("wren", "2.1.0"),
        ("crane", "1.0"),
        ("crane", "2.0"),
    ]
    for index, (ecosystem, version) in enumerate(releases):
        response = client.post(
            "/releases",
            headers=auth("feed-token", f"release-{index}"),
            json={"ecosystem": ecosystem, "package": "libz", "version": version, "day": 0},
        )
        assert response.status_code == 201
        assert response.json()["release"]["ecosystem"] == ecosystem

    invalid = client.post(
        "/releases",
        headers=auth("feed-token", "bad-ecosystem"),
        json={"ecosystem": "unknown", "package": "libz", "version": "1.0.0", "day": 0},
    )
    assert invalid.status_code == 422

    for deployment_id, packages in [
        (
            "d1",
            [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0+local.1"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0"},
            ],
        ),
        ("d2", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]),
    ]:
        scan = client.post(
            f"/deployments/{deployment_id}/scans",
            headers=auth("scanner-token", f"scan-{deployment_id}"),
            json={"day": 0, "packages": packages},
        )
        assert scan.status_code == 200

    duplicate = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "duplicate-package"),
        json={
            "day": 0,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "2.0.0"},
            ],
        },
    )
    assert duplicate.status_code == 422

    for advisory_id, ecosystem, fixed, severity in [
        ("A-wren", "wren", "2.0.0", 90),
        ("A-crane", "crane", "2.0", 80),
    ]:
        response = client.post(
            "/advisories",
            headers=auth("feed-token", f"advisory-{advisory_id}"),
            json={
                "advisory_id": advisory_id,
                "ecosystem": ecosystem,
                "package": "libz",
                "ranges": [{"introduced": "1.0.0" if ecosystem == "wren" else "0.9", "fixed": fixed}],
                "severity": severity,
                "likelihood": 100,
                "day": 0,
            },
        )
        assert response.status_code == 201
        assert response.json()["advisory"]["ecosystem"] == ecosystem

    wren_exposures = client.get(
        "/exposures?ecosystem=wren", headers=auth("ops-token")
    )
    crane_exposures = client.get(
        "/exposures?ecosystem=crane", headers=auth("ops-token")
    )
    assert len(wren_exposures.json()["exposures"]) == 2
    assert wren_exposures.json()["exposures"][0]["version"] == "1.0.0+local.1"
    assert len(crane_exposures.json()["exposures"]) == 1
    assert client.get("/exposures?ecosystem=other", headers=auth("ops-token")).status_code == 422
    deployment = client.get("/deployments/d1", headers=auth("team-1")).json()["deployment"]
    assert [(p["ecosystem"], p["package"]) for p in deployment["packages"]] == [
        ("crane", "libz"),
        ("wren", "libz"),
    ]

    yank_body = {"ecosystem": "wren", "package": "libz", "version": "2.0.0+alias", "day": 0}
    yank = client.post("/yanks", headers=auth("feed-token", "yank-1"), json=yank_body)
    assert yank.status_code == 200
    assert yank.json()["yank"]["version"] == "2.0.0"
    assert client.post("/yanks", headers=auth("feed-token", "yank-1"), json=yank_body).json() == yank.json()
    repeated_yank = client.post(
        "/yanks", headers=auth("feed-token", "yank-2"), json=yank_body
    )
    assert repeated_yank.status_code == 409
    assert repeated_yank.json()["error"]["code"] == "already_yanked"

    plan = client.post(
        "/plans", headers=auth("ops-token", "plan-1"), json={"day": 1, "slots": 1}
    )
    assert plan.status_code == 201
    upgrades = plan.json()["plan"]["upgrades"]
    assert len(upgrades) == 2
    assert all(upgrade["ecosystem"] == "wren" for upgrade in upgrades)
    assert {upgrade["deployment_id"] for upgrade in upgrades} == {"d1", "d2"}
    assert {upgrade["version"] for upgrade in upgrades} == {"2.1.0"}

    denied_freeze = client.post(
        "/freezes",
        headers=auth("team-1", "freeze-other-team"),
        json={"deployment_id": "d3", "from": 2, "until": 3, "day": 1},
    )
    assert denied_freeze.status_code == 404
    freeze = client.post(
        "/freezes",
        headers=auth("team-1", "freeze-own"),
        json={"deployment_id": "d1", "from": 2, "until": 3, "day": 1},
    )
    assert freeze.status_code == 201
    next_plan = client.post(
        "/plans", headers=auth("ops-token", "plan-2"), json={"day": 2, "slots": 1}
    )
    assert next_plan.status_code == 201
    assert next_plan.json()["plan"]["upgrades"] == [
        {"deployment_id": "d2", "ecosystem": "wren", "package": "libz", "version": "2.1.0"}
    ]

    exported = client.get("/_test/export").json()
    assert exported["format"] == "exposure-stage4-v1"
    assert len(exported["yanked_releases"]) == 1
    assert len(exported["freezes"]) == 1

    main_mod.storage.close()
    main_mod.storage = main_mod.storage.__class__(str(db_path))
    restored = client.get("/_test/export").json()
    assert restored["yanked_releases"] == exported["yanked_releases"]
    assert restored["freezes"] == exported["freezes"]


def test_stage1_import_replays_original_response_and_dashboard_is_local(client_and_db):
    client, _, _ = client_and_db
    reset(client)
    request_body = {"package": "libz", "version": "1.0.0", "day": 0}
    original = client.post(
        "/releases", headers=auth("feed-token", "legacy-release"), json=request_body
    )
    assert original.status_code == 201

    legacy = copy.deepcopy(client.get("/_test/export").json())
    legacy["format"] = "exposure-stage1-v1"
    legacy.pop("yanked_releases")
    legacy.pop("freezes")
    legacy.pop("history")
    legacy.pop("temporal_events")
    legacy.pop("known_floor")
    legacy.pop("scan_floor")
    for advisory in legacy["advisories"]:
        advisory.pop("amended_day")
        advisory.pop("withdrawn_day")
    for record in legacy["releases"]:
        record.pop("ecosystem")
        record.pop("requires")
    for record in legacy["idempotency_keys"]:
        if record["path"] == "/releases":
            record["response_body"]["release"].pop("ecosystem")
            record["response_body"]["release"].pop("requires")
    payload = {key: value for key, value in legacy.items() if key != "digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    legacy["digest"] = hashlib.sha256(b"exposure-stage1-v1:" + canonical).hexdigest()

    imported = client.post("/_test/import", json=legacy)
    assert imported.status_code == 204
    replay = client.post(
        "/releases", headers=auth("feed-token", "legacy-release"), json=request_body
    )
    assert replay.status_code == original.status_code
    assert replay.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 0}}
    assert client.get("/_test/export").json()["releases"][0]["ecosystem"] == "plain"

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert 'data-testid="dashboard-token"' in dashboard.text
    assert 'data-testid="dashboard-open"' in dashboard.text
    assert 'data-testid="exposures-ecosystem"' in dashboard.text
    assert "https://" not in dashboard.text
    assert client.get("/summary").status_code == 401