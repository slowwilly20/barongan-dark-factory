"""Stage 4 revision, late-scan, and accepted-risk checks."""
from __future__ import annotations

import copy
import hashlib
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_path = tmp_path / "exposure.db"
    monkeypatch.setenv("EXPOSURE_DB_PATH", str(db_path))
    from exposure import main as main_mod
    from exposure.storage import Storage

    main_mod.storage.close()
    main_mod.storage = Storage(str(db_path))
    with TestClient(main_mod.app) as test_client:
        yield test_client


def auth(token: str, key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Idempotency-Key": key}


def setup_exposure(client: TestClient) -> None:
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
    for version in ("1.0.0", "2.0.0"):
        response = client.post(
            "/releases",
            headers=auth("feed-token", f"release-{version}"),
            json={"package": "pkg", "version": version, "day": 0},
        )
        assert response.status_code == 201
    response = client.post(
        "/advisories",
        headers=auth("feed-token", "advisory-A1"),
        json={
            "advisory_id": "A1",
            "package": "pkg",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        },
    )
    assert response.status_code == 201
    assert response.json()["advisory"]["amended_day"] is None
    assert response.json()["advisory"]["withdrawn_day"] is None
    response = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-1"),
        json={"day": 1, "packages": [{"package": "pkg", "version": "1.0.0"}]},
    )
    assert response.status_code == 200


def test_amendment_changes_day_read_deadline_and_withdrawal_closes_exposure(client):
    setup_exposure(client)
    before = client.get("/exposures", headers={"Authorization": "Bearer team-token"}, params={"as_of": 1})
    assert before.status_code == 200
    assert before.json()["exposures"][0]["fix_by"] == 91

    amended = client.post(
        "/advisories/A1/amendments",
        headers=auth("feed-token", "amend-A1-2"),
        json={"day": 2, "severity": 90},
    )
    assert amended.status_code == 200
    assert amended.json()["advisory"]["amended_day"] == 2
    after = client.get("/exposures", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 2})
    assert after.status_code == 200
    assert after.json()["exposures"][0]["opened_day"] == 1
    assert after.json()["exposures"][0]["fix_by"] == 8
    historical = client.get(
        "/exposures", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 1}
    )
    assert historical.json()["exposures"][0]["fix_by"] == 91

    changed_range = client.post(
        "/advisories/A1/amendments",
        headers=auth("feed-token", "amend-A1-3"),
        json={"day": 3, "ranges": [{"introduced": "2.0.0", "fixed": None}]},
    )
    assert changed_range.status_code == 200
    before_range_change = client.get(
        "/exposures", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 2}
    )
    after_range_change = client.get(
        "/exposures", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 3}
    )
    assert len(before_range_change.json()["exposures"]) == 1
    assert after_range_change.json()["exposures"] == []

    withdrawn = client.post(
        "/advisories/A1/withdrawal",
        headers=auth("feed-token", "withdraw-A1-4"),
        json={"day": 4},
    )
    assert withdrawn.status_code == 200
    assert withdrawn.json()["advisory"]["withdrawn_day"] == 4
    current = client.get("/exposures", headers={"Authorization": "Bearer ops-token"})
    assert current.status_code == 200
    assert current.json()["exposures"] == []
    conflicts = (
        client.post(
            "/advisories/A1/amendments",
            headers=auth("feed-token", "amend-withdrawn"),
            json={"day": 4, "severity": 10},
        ),
        client.post(
            "/advisories/A1/withdrawal",
            headers=auth("feed-token", "withdraw-again"),
            json={"day": 4},
        ),
        client.post(
            "/advisories/A1/exploited",
            headers=auth("feed-token", "exploit-withdrawn"),
            json={"day": 4},
        ),
    )
    assert all(response.status_code == 409 for response in conflicts)
    assert all(response.json()["error"]["code"] == "withdrawn" for response in conflicts)


def test_withdrawn_advisory_survives_restart(client):
    setup_exposure(client)
    withdrawn = client.post(
        "/advisories/A1/withdrawal",
        headers=auth("feed-token", "withdraw-before-restart"),
        json={"day": 2},
    )
    assert withdrawn.status_code == 200

    from exposure import main as main_mod
    from exposure.storage import Storage

    original_storage = main_mod.storage
    db_path = original_storage._db_path
    original_storage.close()
    main_mod.storage = Storage(db_path)

    exposures = client.get("/exposures", headers={"Authorization": "Bearer ops-token"})
    assert exposures.status_code == 200
    assert exposures.json()["exposures"] == []


def test_withdrawn_advisory_export_can_be_reimported(client):
    setup_exposure(client)
    withdrawn = client.post(
        "/advisories/A1/withdrawal",
        headers=auth("feed-token", "withdraw-before-import"),
        json={"day": 2},
    )
    assert withdrawn.status_code == 200

    exported = client.get("/_test/export")
    assert exported.status_code == 200
    imported = client.post("/_test/import", json=exported.json())
    assert imported.status_code == 204


def test_late_scan_updates_only_until_the_next_later_scan(client):
    setup_exposure(client)
    plan = client.post(
        "/plans",
        headers=auth("ops-token", "plan-15"),
        json={"day": 15, "slots": 0},
    )
    assert plan.status_code == 201
    stale_plan = client.post(
        "/plans", headers=auth("ops-token", "plan-14-stale"), json={"day": 14, "slots": 0}
    )
    assert stale_plan.status_code == 409
    assert stale_plan.json()["error"]["code"] == "stale_time"
    boundary_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-at-boundary"),
        json={"day": 1, "packages": [{"package": "pkg", "version": "1.0.0"}]},
    )
    assert boundary_scan.status_code == 200
    too_old_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-outside-boundary"),
        json={"day": 0, "packages": [{"package": "pkg", "version": "1.0.0"}]},
    )
    assert too_old_scan.status_code == 409
    assert too_old_scan.json()["error"]["code"] == "stale_time"

    later_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-10"),
        json={"day": 10, "packages": [{"package": "pkg", "version": "2.0.0"}]},
    )
    assert later_scan.status_code == 200
    late_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-2-late"),
        json={"day": 2, "packages": [{"package": "pkg", "version": "2.0.0"}]},
    )
    assert late_scan.status_code == 200
    assert late_scan.json()["deployment"]["last_scan_day"] == 10

    past = client.get("/exposures", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 3})
    present = client.get("/exposures", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 12})
    assert past.status_code == present.status_code == 200
    assert past.json()["exposures"] == []
    assert present.json()["exposures"] == []
    before_late_scan_was_known = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 3, "known": 3},
    )
    assert len(before_late_scan_was_known.json()["exposures"]) == 1


def test_acceptance_marks_exposure_and_known_requires_as_of(client):
    setup_exposure(client)
    accepted = client.post(
        "/acceptances",
        headers=auth("team-token", "accept-d1-A1"),
        json={"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 1},
    )
    assert accepted.status_code == 201
    assert accepted.json()["acceptance"] == {
        "deployment_id": "d1",
        "advisory_id": "A1",
        "from": 1,
        "until": 10,
    }
    exposures = client.get(
        "/exposures",
        headers={"Authorization": "Bearer team-token"},
        params={"as_of": 1, "known": 1},
    )
    assert exposures.status_code == 200
    assert exposures.json()["exposures"][0]["accepted_until"] == 10
    summary = client.get(
        "/summary",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 1, "known": 1},
    )
    assert summary.status_code == 200
    assert summary.json()["risk"] == 0

    invalid = client.get(
        "/summary",
        headers={"Authorization": "Bearer ops-token"},
        params={"known": 1},
    )
    assert invalid.status_code == 422

    plan = client.post("/plans", headers=auth("ops-token", "plan-11"), json={"day": 11, "slots": 0})
    assert plan.status_code == 201
    expired = client.get(
        "/exposures",
        headers={"Authorization": "Bearer team-token"},
        params={"as_of": 11, "known": 11},
    )
    assert expired.status_code == 200
    assert expired.json()["exposures"][0]["accepted_until"] is None
    assert expired.json()["exposures"][0]["overdue"] is False


def test_exploit_since_is_historical_but_known_tracks_flag_acceptance(client):
    setup_exposure(client)
    flagged = client.post(
        "/advisories/A1/exploited",
        headers=auth("feed-token", "exploit-A1-day2"),
        json={"day": 2, "since": 0},
    )
    assert flagged.status_code == 200

    hindsight = client.get(
        "/exposures", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 1}
    )
    known_at_one = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 1, "known": 1},
    )
    known_at_two = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 1, "known": 2},
    )
    assert hindsight.json()["exposures"][0]["exploited"] is True
    assert known_at_one.json()["exposures"][0]["exploited"] is False
    assert known_at_two.json()["exposures"][0]["exploited"] is True

    published_today = client.post(
        "/advisories",
        headers=auth("feed-token", "advisory-published-day2"),
        json={
            "advisory_id": "A2",
            "package": "pkg",
            "ranges": [{"introduced": "1.0.0", "fixed": None}],
            "severity": 50,
            "likelihood": 100,
            "day": 2,
        },
    )
    assert published_today.status_code == 201
    before_publication = client.post(
        "/advisories/A2/exploited",
        headers=auth("feed-token", "exploit-before-published"),
        json={"day": 3, "since": 1},
    )
    assert before_publication.status_code == 409
    assert before_publication.json()["error"]["code"] == "before_publication"


def test_exploit_since_rejects_explicit_null(client):
    setup_exposure(client)
    null_since = client.post(
        "/advisories/A1/exploited",
        headers=auth("feed-token", "exploit-null-since"),
        json={"day": 2, "since": None},
    )
    assert null_since.status_code == 422
    assert null_since.json()["error"]["code"] == "validation_failed"

    omitted_since = client.post(
        "/advisories/A1/exploited",
        headers=auth("feed-token", "exploit-omitted-since"),
        json={"day": 2},
    )
    assert omitted_since.status_code == 200
    assert omitted_since.json()["advisory"]["exploited_day"] == 2


def test_historical_summary_and_scan_meet_one_second_budget(client):
    deployments = [
        {
            "deployment_id": f"d{index:03d}",
            "team_id": "t1",
            "criticality": 3,
            "windows": [0, 3],
        }
        for index in range(100)
    ]
    reset = client.post(
        "/_test/reset",
        json={
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": deployments,
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        },
    )
    assert reset.status_code == 204

    for version in ("1.0.0", "2.0.0"):
        release = client.post(
            "/releases",
            headers=auth("feed-token", f"perf-release-{version}"),
            json={"package": "pkg", "version": version, "day": 0},
        )
        assert release.status_code == 201
    for index in range(60):
        advisory = client.post(
            "/advisories",
            headers=auth("feed-token", f"perf-advisory-{index}"),
            json={
                "advisory_id": f"A{index:03d}",
                "package": "pkg",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
        )
        assert advisory.status_code == 201

    for index in range(130):
        deployment_index = index if index < 78 else index - 78
        scan = client.post(
            f"/deployments/d{deployment_index:03d}/scans",
            headers=auth("scanner-token", f"perf-scan-{index}"),
            json={"day": 1, "packages": [{"package": "pkg", "version": "1.0.0"}]},
        )
        assert scan.status_code == 200

    started = time.perf_counter()
    summary = client.get(
        "/summary", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 1}
    )
    summary_elapsed = time.perf_counter() - started
    assert summary.status_code == 200
    assert summary.json()["open_exposures"] == 4680
    assert summary_elapsed < 1.0

    started = time.perf_counter()
    scan = client.post(
        "/deployments/d000/scans",
        headers=auth("scanner-token", "perf-scan-after-history"),
        json={"day": 1, "packages": [{"package": "pkg", "version": "1.0.0"}]},
    )
    scan_elapsed = time.perf_counter() - started
    assert scan.status_code == 200
    assert scan_elapsed < 1.0


def test_accepted_risk_is_omitted_from_plans_without_mutating_deployment(client):
    setup_exposure(client)
    accepted = client.post(
        "/acceptances",
        headers=auth("team-token", "accept-plan"),
        json={"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 1},
    )
    assert accepted.status_code == 201

    during_acceptance = client.post(
        "/plans", headers=auth("ops-token", "plan-3"), json={"day": 3, "slots": 1}
    )
    assert during_acceptance.status_code == 201
    assert during_acceptance.json()["plan"]["upgrades"] == []

    after_expiration = client.post(
        "/plans", headers=auth("ops-token", "plan-17"), json={"day": 17, "slots": 1}
    )
    assert after_expiration.status_code == 201
    assert after_expiration.json()["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "pkg", "version": "2.0.0"}
    ]
    deployment = client.get(
        "/deployments/d1", headers={"Authorization": "Bearer ops-token"}
    )
    assert deployment.json()["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "pkg", "version": "1.0.0"}
    ]


def test_stage3_import_sets_known_and_scan_floors(client):
    setup_exposure(client)
    parent_release = client.post(
        "/releases",
        headers=auth("feed-token", "release-app-1"),
        json={
            "package": "app",
            "version": "1.0.0",
            "day": 1,
            "requires": [
                {"package": "pkg", "range": {"introduced": "1.0.0", "fixed": None}}
            ],
        },
    )
    assert parent_release.status_code == 201
    updated_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-with-app"),
        json={
            "day": 1,
            "packages": [
                {"package": "pkg", "version": "1.0.0"},
                {"package": "app", "version": "1.0.0"},
            ],
        },
    )
    assert updated_scan.status_code == 200
    document = copy.deepcopy(client.get("/_test/export").json())
    document["format"] = "exposure-stage3-v1"
    document.pop("temporal_events")
    document.pop("known_floor")
    document.pop("scan_floor")
    for advisory in document["advisories"]:
        advisory.pop("amended_day")
        advisory.pop("withdrawn_day")
    for record in document["idempotency_keys"]:
        if record["path"] == "/advisories":
            record["response_body"]["advisory"].pop("amended_day")
            record["response_body"]["advisory"].pop("withdrawn_day")
    payload = {key: value for key, value in document.items() if key != "digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    document["digest"] = hashlib.sha256(b"exposure-stage3-v1:" + canonical).hexdigest()

    imported = client.post("/_test/import", json=document)
    assert imported.status_code == 204
    replayed_advisory = client.post(
        "/advisories",
        headers=auth("feed-token", "advisory-A1"),
        json={
            "advisory_id": "A1",
            "package": "pkg",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        },
    )
    assert replayed_advisory.status_code == 201
    stage3_reply = next(
        record["response_body"]
        for record in document["idempotency_keys"]
        if record["path"] == "/advisories"
    )
    assert replayed_advisory.json() == stage3_reply
    stale_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-before-import-floor"),
        json={"day": 0, "packages": [{"package": "pkg", "version": "2.0.0"}]},
    )
    assert stale_scan.status_code == 409
    unknown_past = client.get(
        "/summary", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 1, "known": 0}
    )
    assert unknown_past.status_code == 422
    known_at_import = client.get(
        "/summary", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 1, "known": 1}
    )
    assert known_at_import.status_code == 200
    exposures = client.get(
        "/exposures", headers={"Authorization": "Bearer ops-token"}, params={"as_of": 1, "known": 1}
    )
    assert exposures.status_code == 200
    assert exposures.json()["exposures"][0]["via"] == ["app"]


def test_late_scan_revision_updates_historical_via_at_known_day(client):
    setup_exposure(client)
    for package, version, dependency, introduced, fixed in (
        ("lib008", "2.0.0", "pkg", "1.0.0", "2.0.0"),
        ("lib004", "1.0.0", "lib008", "2.0.0", "3.0.0"),
        ("lib004", "2.0.0", None, None, None),
    ):
        release = client.post(
            "/releases",
            headers=auth("feed-token", f"release-{package}-{version}"),
            json={
                "package": package,
                "version": version,
                "day": 1,
                "requires": [] if dependency is None else [
                    {
                        "package": dependency,
                        "range": {"introduced": introduced, "fixed": fixed},
                    }
                ],
            },
        )
        assert release.status_code == 201

    advance_to_eight = client.post(
        "/plans", headers=auth("ops-token", "advance-to-eight"), json={"day": 8, "slots": 0}
    )
    assert advance_to_eight.status_code == 201

    initial_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "scan-with-lib008-v2"),
        json={
            "day": 8,
            "packages": [
                {"package": "pkg", "version": "1.0.0"},
                {"package": "lib008", "version": "2.0.0"},
                {"package": "lib004", "version": "1.0.0"},
            ],
        },
    )
    assert initial_scan.status_code == 200

    advanced = client.post(
        "/plans", headers=auth("ops-token", "advance-known-day"), json={"day": 17, "slots": 0}
    )
    assert advanced.status_code == 201

    known_at_sixteen_before_revision = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 8, "known": 16},
    )
    assert known_at_sixteen_before_revision.status_code == 200
    assert len(known_at_sixteen_before_revision.json()["exposures"]) == 1
    assert known_at_sixteen_before_revision.json()["exposures"][0]["via"] == ["lib004"]

    revised_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "late-scan-with-new-parent"),
        json={
            "day": 8,
            "packages": [
                {"package": "pkg", "version": "1.0.0"},
                {"package": "lib008", "version": "2.0.0"},
                {"package": "lib004", "version": "2.0.0"},
            ],
        },
    )
    assert revised_scan.status_code == 200

    known_at_seventeen = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 8, "known": 17},
    )
    known_at_sixteen_after_revision = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 8, "known": 16},
    )
    assert known_at_seventeen.status_code == known_at_sixteen_after_revision.status_code == 200
    assert len(known_at_seventeen.json()["exposures"]) == 1
    assert len(known_at_sixteen_after_revision.json()["exposures"]) == 1
    assert known_at_seventeen.json()["exposures"][0]["via"] == ["lib008"]
    assert known_at_sixteen_after_revision.json()["exposures"][0]["via"] == ["lib004"]


@pytest.mark.parametrize(
    "lower_bound, ecosystem, parent_version",
    [("1.0.0", "plain", "1.0.0"), ("2.0.0", "plain", "1.0.0"),
     ("2.0.0", "wren", "1.0.0+local.1")],
)
def test_late_scan_uses_parent_declaration_even_out_of_range(client, lower_bound, ecosystem, parent_version):
    reset = client.post(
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
    assert reset.status_code == 204

    for package, version, requires in (
        ("component", "1.4.1", []),
        (
            "app",
            "1.0.0",
            [
                {
                    "package": "component",
                    "range": {"introduced": lower_bound, "fixed": "3.0.0"},
                }
            ],
        ),
        ("app", "2.0.0", []),
    ):
        release = client.post(
            "/releases",
            headers=auth("feed-token", f"release-{package}-{version}"),
            json={"ecosystem": ecosystem, "package": package, "version": version, "day": 1, "requires": requires},
        )
        assert release.status_code == 201

    advisory = client.post(
        "/advisories",
        headers=auth("feed-token", "advisory-component"),
        json={
            "advisory_id": "ADV-TEST",
            "ecosystem": ecosystem,
            "package": "component",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 1,
        },
    )
    assert advisory.status_code == 201

    initial_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "initial-direct-component"),
        json={
            "day": 9,
            "packages": [
                {"ecosystem": ecosystem, "package": "component", "version": "1.4.1"},
                {"ecosystem": ecosystem, "package": "app", "version": "2.0.0"},
            ],
        },
    )
    assert initial_scan.status_code == 200
    advance_known_day = client.post(
        "/plans", headers=auth("ops-token", "advance-to-day-17"), json={"day": 17, "slots": 0}
    )
    assert advance_known_day.status_code == 201

    before_revision = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 9, "known": 16},
    )
    assert before_revision.status_code == 200
    assert len(before_revision.json()["exposures"]) == 1
    assert before_revision.json()["exposures"][0]["opened_day"] == 9
    assert before_revision.json()["exposures"][0]["via"] == ["component"]

    revised_scan = client.post(
        "/deployments/d1/scans",
        headers=auth("scanner-token", "late-parent-scan"),
        json={
            "day": 9,
            "packages": [
                {"ecosystem": ecosystem, "package": "component", "version": "1.4.1"},
                {"ecosystem": ecosystem, "package": "app", "version": parent_version},
            ],
        },
    )
    assert revised_scan.status_code == 200

    after_revision = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 9, "known": 17},
    )
    repeat_before_revision = client.get(
        "/exposures",
        headers={"Authorization": "Bearer ops-token"},
        params={"as_of": 9, "known": 16},
    )
    assert after_revision.status_code == repeat_before_revision.status_code == 200
    assert len(after_revision.json()["exposures"]) == 1
    assert len(repeat_before_revision.json()["exposures"]) == 1
    assert after_revision.json()["exposures"][0]["opened_day"] == 9
    assert repeat_before_revision.json()["exposures"][0]["opened_day"] == 9
    assert after_revision.json()["exposures"][0]["via"] == ["app"]
    assert repeat_before_revision.json()["exposures"][0]["via"] == ["component"]
    for params in ({"as_of": 9}, {}):
        result = client.get("/exposures", headers={"Authorization": "Bearer ops-token"}, params=params)
        assert result.json()["exposures"][0]["via"] == ["app"]
