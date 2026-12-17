import asyncio
import json
import os
import sys
from pathlib import Path

from fastapi import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from exposure.storage import Storage, _namespace_legacy_callers


def test_legacy_callers_are_upgraded_only_when_unambiguous():
    records = [
        {"caller": "ops", "key": "role-key"},
        {"caller": "team-a", "key": "team-key"},
        {"caller": "feed", "key": "collision-key"},
    ]

    _namespace_legacy_callers(
        [{"team_id": "team-a"}, {"team_id": "feed"}],
        records,
    )

    assert records == [
        {"caller": "role:ops", "key": "role-key"},
        {"caller": "team:team-a", "key": "team-key"},
        {"caller": "feed", "key": "collision-key"},
    ]


def _request(path, body, key):
    encoded_body = json.dumps(body).encode("utf-8")

    async def receive():
        return {"type": "http.request", "body": encoded_body, "more_body": False}

    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [
                (b"content-type", b"application/json"),
                (b"idempotency-key", key.encode("ascii")),
            ],
        },
        receive,
    )


def test_role_and_team_identities_remain_separate():
    original_db_path = os.environ.get("EXPOSURE_DB_PATH")
    os.environ["EXPOSURE_DB_PATH"] = ":memory:"
    try:
        from exposure import main
    finally:
        if original_db_path is None:
            os.environ.pop("EXPOSURE_DB_PATH", None)
        else:
            os.environ["EXPOSURE_DB_PATH"] = original_db_path

    storage = Storage(":memory:")
    original_storage = main.storage
    main.storage = storage
    storage.reset(
        [
            {"team_id": "ops", "token": "ops-team-token"},
            {"team_id": "t", "token": "t-team-token"},
        ],
        [
            {
                "deployment_id": "ops-deployment",
                "team_id": "ops",
                "criticality": 1,
                "windows": [0],
            },
            {
                "deployment_id": "t-deployment",
                "team_id": "t",
                "criticality": 1,
                "windows": [0],
            },
        ],
        "feed-token",
        "scanner-token",
        "ops-role-token",
    )

    async def check_routes():
        async def expect_error(awaitable, status_code):
            try:
                await awaitable
            except main.APIError as error:
                assert error.status_code == status_code
            else:
                raise AssertionError(f"expected API status {status_code}")

        team_token = "Bearer ops-team-token"
        role_token = "Bearer ops-role-token"
        await expect_error(main.get_deployment("t-deployment", team_token), 404)
        await expect_error(main.get_summary(team_token), 403)
        await expect_error(
            main.create_plan(_request("/plans", {"day": 0, "slots": 1}, "team-plan"), team_token),
            403,
        )

        foreign_freeze = await main.create_freeze(
            _request(
                "/freezes",
                {"deployment_id": "t-deployment", "from": 0, "until": 1, "day": 0},
                "foreign-freeze",
            ),
            team_token,
        )
        assert foreign_freeze.status_code == 404

        team_freeze = await main.create_freeze(
            _request(
                "/freezes",
                {"deployment_id": "ops-deployment", "from": 0, "until": 1, "day": 0},
                "shared-freeze-key",
            ),
            team_token,
        )
        role_freeze = await main.create_freeze(
            _request(
                "/freezes",
                {"deployment_id": "ops-deployment", "from": 0, "until": 2, "day": 0},
                "shared-freeze-key",
            ),
            role_token,
        )
        assert team_freeze.status_code == 201
        assert role_freeze.status_code == 201
        assert json.loads(role_freeze.body)["freeze"]["until"] == 2

        rotation = await main.rotate_token(
            _request(
                "/tokens",
                {"team_id": "ops", "token": "rotated-ops-team-token", "day": 0},
                "rotate-ops-team",
            ),
            role_token,
        )
        assert rotation.status_code == 200
        await expect_error(main.get_deployment("ops-deployment", team_token), 401)
        rotated_team = await main.get_deployment(
            "ops-deployment", "Bearer rotated-ops-team-token"
        )
        assert rotated_team.status_code == 200
        assert (await main.get_summary(role_token)).status_code == 200

    try:
        asyncio.run(check_routes())
    finally:
        main.storage = original_storage
        storage.close()


if __name__ == "__main__":
    test_legacy_callers_are_upgraded_only_when_unambiguous()
    test_role_and_team_identities_remain_separate()