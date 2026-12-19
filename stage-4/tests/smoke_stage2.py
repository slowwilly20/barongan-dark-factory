"""HTTP smoke check for an already-running Stage 3 service."""
from __future__ import annotations

import copy
import hashlib
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen


BASE_URL = "http://127.0.0.1:8080"


def request(method: str, path: str, body=None, token=None, key=None):
    headers = {}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    req = Request(BASE_URL + path, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


def json_request(method: str, path: str, body=None, token=None, key=None):
    status, content = request(method, path, body=body, token=token, key=key)
    return status, json.loads(content) if content else None


def main() -> None:
    assert request("GET", "/health")[0] == 200
    status, dashboard = request("GET", "/dashboard")
    assert status == 200 and b'data-testid="dashboard-token"' in dashboard
    assert json_request("GET", "/summary")[0] == 401

    reset = {
        "teams": [{"team_id": "team", "token": "team-token"}],
        "deployments": [
            {"deployment_id": "dep", "team_id": "team", "criticality": 3, "windows": [1, 2]}
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }
    assert request("POST", "/_test/reset", reset)[0] == 204

    for index, version in enumerate(("1.0.0", "2.0.0", "2.1.0")):
        status, response = json_request(
            "POST",
            "/releases",
            {"ecosystem": "wren", "package": "libz", "version": version, "day": 0},
            "feed-token",
            f"release-{index}",
        )
        assert status == 201 and response["release"]["ecosystem"] == "wren"

    status, response = json_request(
        "POST",
        "/deployments/dep/scans",
        {
            "day": 0,
            "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0+build.1"}],
        },
        "scanner-token",
        "scan-1",
    )
    assert status == 200

    status, response = json_request(
        "POST",
        "/advisories",
        {
            "advisory_id": "ADV-1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 90,
            "likelihood": 100,
            "day": 0,
        },
        "feed-token",
        "advisory-1",
    )
    assert status == 201 and response["advisory"]["ecosystem"] == "wren"

    status, response = json_request("GET", "/exposures?ecosystem=wren", token="ops-token")
    assert status == 200 and len(response["exposures"]) == 1
    assert response["exposures"][0]["version"] == "1.0.0+build.1"

    status, response = json_request(
        "POST",
        "/yanks",
        {"ecosystem": "wren", "package": "libz", "version": "2.0.0+alias", "day": 0},
        "feed-token",
        "yank-1",
    )
    assert status == 200 and response["yank"]["version"] == "2.0.0"

    status, response = json_request(
        "POST", "/plans", {"day": 1, "slots": 1}, "ops-token", "plan-1"
    )
    assert status == 201
    assert response["plan"]["upgrades"] == [
        {"deployment_id": "dep", "ecosystem": "wren", "package": "libz", "version": "2.1.0"}
    ]

    status, response = json_request(
        "POST",
        "/freezes",
        {"deployment_id": "dep", "from": 2, "until": 3, "day": 1},
        "team-token",
        "freeze-1",
    )
    assert status == 201
    status, response = json_request(
        "POST", "/plans", {"day": 2, "slots": 1}, "ops-token", "plan-2"
    )
    assert status == 201 and response["plan"]["upgrades"] == []

    assert request("POST", "/_test/reset", reset)[0] == 204
    request_body = {"package": "legacy-lib", "version": "1.0.0", "day": 0}
    status, original = json_request(
        "POST", "/releases", request_body, "feed-token", "legacy-release"
    )
    assert status == 201
    legacy = copy.deepcopy(json_request("GET", "/_test/export")[1])

    def remove_ecosystem(value):
        if isinstance(value, list):
            return [remove_ecosystem(item) for item in value]
        if isinstance(value, dict):
            return {
                key: remove_ecosystem(item)
                for key, item in value.items()
                if key != "ecosystem"
            }
        return value

    legacy = remove_ecosystem(legacy)
    legacy.pop("yanked_releases")
    legacy.pop("freezes")
    legacy.pop("history")
    for release in legacy["releases"]:
        release.pop("requires")
    for record in legacy["idempotency_keys"]:
        if record["path"] == "/releases":
            record["response_body"]["release"].pop("requires")
    original["release"].pop("requires")
    legacy["format"] = "exposure-stage1-v1"
    payload = {key: value for key, value in legacy.items() if key != "digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    legacy["digest"] = hashlib.sha256(b"exposure-stage1-v1:" + canonical).hexdigest()
    assert request("POST", "/_test/import", legacy)[0] == 204
    status, replay = json_request(
        "POST", "/releases", request_body, "feed-token", "legacy-release"
    )
    assert status == 201 and replay == {
        "release": {"package": "legacy-lib", "version": "1.0.0", "day": 0}
    }
    status, migrated = json_request("GET", "/_test/export")
    assert status == 200 and migrated["format"] == "exposure-stage3-v1"
    assert migrated["releases"][0]["ecosystem"] == "plain"
    print("Stage 3 HTTP smoke checks passed.")


if __name__ == "__main__":
    main()