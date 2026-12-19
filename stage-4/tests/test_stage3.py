"""Stage 3 dependency and historical-read checks."""
from __future__ import annotations

import copy
import hashlib
import json
import time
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


def auth(token: str, key: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if key is not None:
        headers["Idempotency-Key"] = key
    return headers


def reset(client: TestClient) -> None:
    response = client.post(
        "/_test/reset",
        json={
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        },
    )
    assert response.status_code == 204


def release(client: TestClient, package: str, version: str, day: int = 0, **extra):
    return client.post(
        "/releases",
        headers=auth("feed-token", f"release-{package}-{version}"),
        json={"ecosystem": "wren", "package": package, "version": version, "day": day, **extra},
    )


def test_release_requirements_are_validated_and_exposures_include_top_level_paths(client_and_db):
    client, main_mod, db_path = client_and_db
    reset(client)

    libz = release(client, "libz", "1.0.0")
    assert libz.status_code == 201
    assert libz.json()["release"]["requires"] == []

    required = {"introduced": "1.0.0", "fixed": "2.0.0"}
    for package, version, requirements in [
        ("api", "1.0.0", [{"package": "libz", "range": required}]),
        ("worker", "1.0.0", [{"package": "libz", "range": required}]),
        (
            "umbrella",
            "1.0.0",
            [
                {"package": "api", "range": {"introduced": "1.0.0", "fixed": None}},
                {"package": "worker", "range": {"introduced": "1.0.0", "fixed": None}},
            ],
        ),
    ]:
        response = release(client, package, version, requires=requirements)
        assert response.status_code == 201
        assert response.json()["release"]["requires"] == requirements

    bad_self = release(
        client,
        "badpkg",
        "1.0.0",
        requires=[{"package": "badpkg", "range": {"introduced": None, "fixed": None}}],
    )
    assert bad_self.status_code == 422

    bad_range = release(
        client,
        "badpkg",
        "1.0.0",
        requires=[{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
    )
    assert bad_range.status_code == 422

    scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-1"),
        json={
            "day": 1,
            "packages": [
                {"ecosystem": "wren", "package": "umbrella", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        },
    )
    assert scan.status_code == 200
    advisory = client.post(
        "/advisories",
        headers=auth("feed-token", "advisory-1"),
        json={
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 75,
            "likelihood": 100,
            "day": 1,
        },
    )
    assert advisory.status_code == 201

    exposures = client.get("/exposures", headers=auth("ops-token")).json()["exposures"]
    assert len(exposures) == 1
    assert exposures[0]["via"] == ["umbrella"]

    exported = client.get("/_test/export").json()
    umbrella_release = next(
        item
        for item in exported["releases"]
        if item["package"] == "umbrella"
    )
    assert umbrella_release["requires"] == [
        {"package": "api", "range": {"introduced": "1.0.0", "fixed": None}},
        {"package": "worker", "range": {"introduced": "1.0.0", "fixed": None}},
    ]
    assert client.post("/_test/import", json=exported).status_code == 204

    from exposure.storage import Storage

    main_mod.storage.close()
    main_mod.storage = Storage(str(db_path))
    restored = client.get("/exposures", headers=auth("ops-token")).json()["exposures"]
    assert len(restored) == 1
    assert restored[0]["via"] == ["umbrella"]


def _dependency_plan_fixture(client: TestClient) -> None:
    reset(client)
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        assert release(client, "libz", version).status_code == 201

    libz_old = {"introduced": "1.0.0", "fixed": "1.1.0"}
    libz_new = {"introduced": "1.1.0", "fixed": "3.0.0"}
    worker_new = {"introduced": "1.1.0", "fixed": "2.0.0"}
    assert release(
        client,
        "api",
        "1.0.0",
        requires=[{"package": "libz", "range": libz_old}],
    ).status_code == 201
    assert release(
        client,
        "api",
        "2.0.0",
        requires=[{"package": "libz", "range": libz_new}],
    ).status_code == 201
    assert release(
        client,
        "worker",
        "1.0.0",
        requires=[{"package": "libz", "range": libz_old}],
    ).status_code == 201
    assert release(
        client,
        "worker",
        "2.0.0",
        requires=[{"package": "libz", "range": worker_new}],
    ).status_code == 201

    scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-1"),
        json={
            "day": 0,
            "packages": [
                {"ecosystem": "wren", "package": name, "version": "1.0.0"}
                for name in ("libz", "api", "worker")
            ],
        },
    )
    assert scan.status_code == 200
    advisory = client.post(
        "/advisories",
        headers=auth("feed-token", "advisory-1"),
        json={
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 90,
            "likelihood": 100,
            "day": 0,
        },
    )
    assert advisory.status_code == 201


def test_plan_adds_compatible_dependency_set_and_obeys_slot_boundary(client_and_db):
    client, _, _ = client_and_db
    _dependency_plan_fixture(client)

    plan = client.post(
        "/plans", headers=auth("ops-token", "plan-3"), json={"day": 0, "slots": 3}
    )
    assert plan.status_code == 201
    upgrades = plan.json()["plan"]["upgrades"]
    assert {(item["package"], item["version"]) for item in upgrades} == {
        ("libz", "1.1.0"),
        ("api", "2.0.0"),
        ("worker", "2.0.0"),
    }
    assert all(item["ecosystem"] == "wren" for item in upgrades)

    reset(client)
    _dependency_plan_fixture(client)
    too_few_slots = client.post(
        "/plans", headers=auth("ops-token", "plan-2"), json={"day": 0, "slots": 2}
    )
    assert too_few_slots.status_code == 201
    assert too_few_slots.json()["plan"]["upgrades"] == []


def test_dependency_plan_shares_one_slot_across_deployments(client_and_db):
    client, _, _ = client_and_db
    response = client.post(
        "/_test/reset",
        json={
            "teams": [
                {"team_id": "t1", "token": "team-1"},
                {"team_id": "t2", "token": "team-2"},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": [0]},
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        },
    )
    assert response.status_code == 204
    assert release(
        client,
        "libz",
        "1.0.0",
        requires=[{"package": "ghost", "range": {"introduced": None, "fixed": None}}],
    ).status_code == 201
    assert release(client, "libz", "1.1.0").status_code == 201
    for index, deployment_id in enumerate(("d1", "d2")):
        assert client.post(
            f"/deployments/{deployment_id}/scans",
            headers=auth("scanner-token", f"scan-{index}"),
            json={
                "day": 0,
                "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
            },
        ).status_code == 200
    assert client.post(
        "/advisories",
        headers=auth("feed-token", "advisory-shared"),
        json={
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 80,
            "likelihood": 100,
            "day": 0,
        },
    ).status_code == 201

    plan = client.post(
        "/plans", headers=auth("ops-token", "shared-slot-plan"), json={"day": 0, "slots": 1}
    )
    assert plan.status_code == 201
    upgrades = plan.json()["plan"]["upgrades"]
    assert len(upgrades) == 2
    assert {item["deployment_id"] for item in upgrades} == {"d1", "d2"}
    assert {(item["ecosystem"], item["package"], item["version"]) for item in upgrades} == {
        ("wren", "libz", "1.1.0")
    }


def test_as_of_exposures_summary_and_deployment_reconstruct_history(client_and_db):
    client, _, _ = client_and_db
    reset(client)
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        response = client.post(
            "/releases",
            headers=auth("feed-token", f"release-{version}"),
            json={"package": "libz", "version": version, "day": 0},
        )
        assert response.status_code == 201

    advisory = client.post(
        "/advisories",
        headers=auth("feed-token", "advisory-1"),
        json={
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 75,
            "likelihood": 100,
            "day": 1,
        },
    )
    assert advisory.status_code == 201
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-2"),
        json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    assert client.post(
        "/deployments/d1/changes",
        headers=auth("ops-token", "change-3"),
        json={"day": 3, "criticality": 5, "windows": [1, 4]},
    ).status_code == 200
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-4"),
        json={"day": 4, "packages": [{"package": "libz", "version": "1.1.0"}]},
    ).status_code == 200
    assert client.post(
        "/advisories/A1/exploited",
        headers=auth("feed-token", "exploit-5"),
        json={"day": 5},
    ).status_code == 200
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-6"),
        json={"day": 6, "packages": [{"package": "libz", "version": "2.0.0"}]},
    ).status_code == 200
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-7"),
        json={"day": 7, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    day_two = client.get("/exposures?as_of=2", headers=auth("team-token")).json()["exposures"]
    assert len(day_two) == 1
    assert day_two[0]["version"] == "1.0.0"
    assert day_two[0]["opened_day"] == 2
    assert day_two[0]["via"] == ["libz"]
    assert day_two[0]["exploited"] is False
    assert client.get("/summary?as_of=2", headers=auth("ops-token")).json() == {
        "day": 2,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 0,
        "risk": 225,
    }

    day_four = client.get("/exposures?as_of=4", headers=auth("ops-token")).json()["exposures"]
    assert day_four[0]["version"] == "1.1.0"
    assert day_four[0]["opened_day"] == 2
    assert client.get("/summary?as_of=4", headers=auth("ops-token")).json()["risk"] == 375
    deployment = client.get("/deployments/d1?as_of=4", headers=auth("team-token")).json()["deployment"]
    assert deployment["criticality"] == 5
    assert deployment["windows"] == [1, 4]
    assert deployment["packages"][0]["version"] == "1.1.0"
    assert deployment["last_scan_day"] == 4

    assert client.get("/summary?as_of=5", headers=auth("ops-token")).json()["risk"] == 3750
    assert client.get("/summary?as_of=5", headers=auth("ops-token")).json()["exploited_open"] == 1
    assert client.get("/exposures?as_of=6", headers=auth("ops-token")).json()["exposures"] == []

    reopened = client.get("/exposures?as_of=7", headers=auth("ops-token")).json()["exposures"]
    assert reopened[0]["opened_day"] == 7
    assert reopened[0]["fix_by"] == 37
    assert reopened[0]["exploited"] is True
    assert client.post(
        "/deployments/d1/changes",
        headers=auth("ops-token", "change-38"),
        json={"day": 38, "criticality": 4},
    ).status_code == 200
    day_37 = client.get("/summary?as_of=37", headers=auth("ops-token")).json()
    assert day_37["overdue"] == 0
    assert day_37["risk"] == 3750
    day_38 = client.get("/summary?as_of=38", headers=auth("ops-token")).json()
    assert day_38["overdue"] == 1
    assert day_38["risk"] == 15000
    assert client.get("/exposures?as_of=38", headers=auth("ops-token")).json()["exposures"][0]["overdue"] is True
    day_37_deployment = client.get(
        "/deployments/d1?as_of=37", headers=auth("ops-token")
    ).json()["deployment"]
    day_38_deployment = client.get(
        "/deployments/d1?as_of=38", headers=auth("ops-token")
    ).json()["deployment"]
    assert day_37_deployment["criticality"] == 5
    assert day_38_deployment["criticality"] == 4
    assert client.get("/summary?as_of=39", headers=auth("ops-token")).status_code == 422
    assert client.get(
        "/exposures?limit=0&after=bad&as_of=bad", headers=auth("ops-token")
    ).json()["error"]["message"] == "limit out of range"
    assert client.get(
        "/exposures?limit=1&after=bad&as_of=bad", headers=auth("ops-token")
    ).json()["error"]["message"] == "invalid after parameter"


def _as_stage2_export(stage3_export: dict) -> dict:
    exported = copy.deepcopy(stage3_export)
    exported["format"] = "exposure-stage2-v1"
    exported.pop("history")
    exported.pop("temporal_events")
    exported.pop("known_floor")
    exported.pop("scan_floor")
    for advisory_record in exported["advisories"]:
        advisory_record.pop("amended_day")
        advisory_record.pop("withdrawn_day")
    for release_record in exported["releases"]:
        release_record.pop("requires")
    for record in exported["idempotency_keys"]:
        if record["path"] == "/releases":
            record["response_body"]["release"].pop("requires", None)
    payload = {key: value for key, value in exported.items() if key != "digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    exported["digest"] = hashlib.sha256(b"exposure-stage2-v1:" + canonical).hexdigest()
    return exported


def test_stage2_import_preserves_replies_and_sets_history_floor(client_and_db):
    client, main_mod, db_path = client_and_db
    reset(client)
    request_body = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}
    original = client.post(
        "/releases", headers=auth("feed-token", "legacy-release"), json=request_body
    )
    assert original.status_code == 201
    assert client.post(
        "/releases",
        headers=auth("feed-token", "legacy-fixed"),
        json={"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0},
    ).status_code == 201
    assert client.post(
        "/advisories",
        headers=auth("feed-token", "legacy-advisory"),
        json={
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 75,
            "likelihood": 100,
            "day": 1,
        },
    ).status_code == 201
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "legacy-scan"),
        json={"day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    stage2_document = _as_stage2_export(client.get("/_test/export").json())
    assert stage2_document["format"] == "exposure-stage2-v1"
    invalid_stage2 = copy.deepcopy(stage2_document)
    invalid_stage2["deployments"] = [{}]
    invalid_payload = {key: value for key, value in invalid_stage2.items() if key != "digest"}
    invalid_stage2["digest"] = hashlib.sha256(
        b"exposure-stage2-v1:"
        + json.dumps(invalid_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert client.post("/_test/import", json=invalid_stage2).status_code == 422
    assert client.post("/_test/import", json=stage2_document).status_code == 204

    replay = client.post(
        "/releases", headers=auth("feed-token", "legacy-release"), json=request_body
    )
    assert replay.status_code == original.status_code
    assert replay.json() == {
        "release": {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}
    }
    assert client.get("/exposures?as_of=3", headers=auth("ops-token")).status_code == 422
    assert len(client.get("/exposures?as_of=4", headers=auth("ops-token")).json()["exposures"]) == 1

    assert client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "after-import-scan"),
        json={"day": 5, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
    ).status_code == 200
    assert len(client.get("/exposures?as_of=4", headers=auth("ops-token")).json()["exposures"]) == 1
    assert client.get("/exposures?as_of=5", headers=auth("ops-token")).json()["exposures"] == []

    from exposure.storage import Storage

    main_mod.storage.close()
    main_mod.storage = Storage(str(db_path))
    assert len(client.get("/exposures?as_of=4", headers=auth("ops-token")).json()["exposures"]) == 1


def test_dependency_bundle_search_avoids_cartesian_dead_end(client_and_db):
    client, _, _ = client_and_db
    reset(client)
    libz_range = {"introduced": "1.0.0", "fixed": "2.0.0"}
    package_records = [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]
    assert release(client, "libz", "1.0.0").status_code == 201
    assert release(client, "libz", "2.0.0").status_code == 201
    for index in range(11):
        package = f"app{index:02}"
        requirements = [{"package": "libz", "range": libz_range}]
        assert release(client, package, "1.0.0", requires=requirements).status_code == 201
        package_records.append(
            {"ecosystem": "wren", "package": package, "version": "1.0.0"}
        )
        if index < 10:
            for version, fixed in (
                ("2.0.0", "3.0.0"),
                ("3.0.0", "4.0.0"),
                ("4.0.0", "5.0.0"),
            ):
                requirements = [
                    {
                        "package": "libz",
                        "range": {"introduced": "2.0.0", "fixed": fixed},
                    }
                ]
                response = release(client, package, version, requires=requirements)
                assert response.status_code == 201

    assert client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "bundle-scan"),
        json={"day": 0, "packages": package_records},
    ).status_code == 200
    assert client.post(
        "/advisories",
        headers=auth("feed-token", "bundle-advisory"),
        json={
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [libz_range],
            "severity": 90,
            "likelihood": 100,
            "day": 0,
        },
    ).status_code == 201

    started = time.perf_counter()
    response = client.post(
        "/plans", headers=auth("ops-token", "bundle-plan"), json={"day": 0, "slots": 12}
    )
    elapsed = time.perf_counter() - started

    assert response.status_code == 201
    assert response.json()["plan"]["upgrades"] == []
    assert elapsed < 1.0


def test_historical_reads_stay_within_request_timeout(client_and_db):
    client, _, _ = client_and_db
    deployments = [
        {"deployment_id": f"d{index:03}", "team_id": "t1", "criticality": 3, "windows": [0]}
        for index in range(100)
    ]
    reset_response = client.post(
        "/_test/reset",
        json={
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": deployments,
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        },
    )
    assert reset_response.status_code == 204
    assert release(client, "libz", "1.0.0").status_code == 201
    package = {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}
    for deployment in deployments:
        assert client.post(
            f"/deployments/{deployment['deployment_id']}/scans",
            headers=auth("scanner-token", f"history-scan-{deployment['deployment_id']}"),
            json={"day": 0, "packages": [package]},
        ).status_code == 200
    for day in range(1, 41):
        assert client.post(
            "/advisories",
            headers=auth("feed-token", f"history-advisory-{day}"),
            json={
                "advisory_id": f"A{day:02}",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 90,
                "likelihood": 100,
                "day": day,
            },
        ).status_code == 201

    requests = (
        ("/summary?as_of=39", {"day", "open_exposures", "risk"}),
        ("/deployments/d000?as_of=39", {"deployment"}),
        ("/exposures?as_of=39&limit=1", {"exposures", "has_more"}),
    )
    for path, required_keys in requests:
        started = time.perf_counter()
        response = client.get(path, headers=auth("ops-token"))
        elapsed = time.perf_counter() - started
        assert response.status_code == 200
        assert required_keys.issubset(response.json())
        assert elapsed < 1.0