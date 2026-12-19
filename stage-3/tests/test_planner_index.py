from exposure.models import Advisory, Deployment, OpenExposure, Release
from exposure.storage import ServiceState, Storage


def test_candidate_index_reused_across_score_and_release_transitions():
    storage = Storage(":memory:")
    storage._state = ServiceState(
        deployments={
            "dep": Deployment("dep", "team", 1, list(range(7))),
        },
        advisories={
            "A01": Advisory(
                "A01", "libz", [{"introduced": None, "fixed": "2.0"}],
                10, 100, 0, None, "heron"
            ),
            "A02": Advisory(
                "A02", "libz", [{"introduced": None, "fixed": "3.0"}],
                6, 100, 0, 2, "heron"
            ),
        },
        open_exposures={
            ("dep", "A01"): OpenExposure(
                "dep", "A01", "libz", "1.0", 0, 1, "heron"
            ),
            ("dep", "A02"): OpenExposure(
                "dep", "A02", "libz", "1.0", 0, 10, "heron"
            ),
        },
        releases={
            ("heron", "libz", version): Release("libz", version, release_day, "heron")
            for version, release_day in (("1.0", 0), ("2.0", 0), ("3.0", 2))
        },
        releases_by_package={("heron", "libz"): ["1.0", "2.0", "3.0"]},
    )

    try:
        day_one = storage._generate_plan_locked(1, 1)
        assert [upgrade["version"] for upgrade in day_one] == ["2.0"]
        assert len(storage._plan_candidate_index_cache) == 1

        day_two = storage._generate_plan_locked(2, 1)
        assert [upgrade["version"] for upgrade in day_two] == ["3.0"]
        assert len(storage._plan_candidate_index_cache) == 1
        assert len(storage._plan_rank_cache) == 2
    finally:
        storage.close()