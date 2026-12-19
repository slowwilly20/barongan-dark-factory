"""Crash-safe SQLite-backed storage layer for the Exposure service."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from copy import deepcopy
from functools import cmp_to_key
from heapq import heappop, heappush, merge
import hashlib
import hmac
import json
import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from threading import RLock
from typing import Any, Optional

from .models import (
    Advisory,
    Change,
    Deployment,
    IdempotencyRecord,
    OpenExposure,
    Plan,
    RangeModel,
    Release,
    Scan,
    Team,
    Freeze,
    Yank,
    compute_fix_by,
    compute_weight,
    parse_version,
    validate_id,
    validate_idempotency_key,
    validate_ecosystem,
    validate_package_name,
    validate_version,
    version_compare,
    version_in_any_range,
)

LEGACY_EXPORT_FORMAT = "exposure-stage1-v1"
STAGE2_EXPORT_FORMAT = "exposure-stage2-v1"
STAGE3_EXPORT_FORMAT = "exposure-stage3-v1"
EXPORT_FORMAT = "exposure-stage4-v1"
_PlanPackageRanks = tuple[tuple[int, OpenExposure, Optional[int], int], ...]
_PlanEligibleReleases = tuple[tuple[str, int], ...]
_PlanReleaseCatalog = tuple[_PlanEligibleReleases, tuple[int, ...], tuple[int, ...]]
_PlanCandidate = tuple[int, int, _PlanReleaseCatalog]
_PlanPackageSignature = tuple[
    str, str, tuple[tuple[int, str, str, Optional[int], int], ...]
]


@dataclass(frozen=True)
class _PlanPackageCandidateIndex:
    candidates: tuple[_PlanCandidate, ...]
    all_mask: int
    exploited_days: tuple[int, ...]
    exploited_masks: tuple[int, ...]
    fix_by_days: tuple[int, ...]
    overdue_masks: tuple[int, ...]
    release_days: tuple[int, ...]
    release_masks: tuple[int, ...]


_PlanPackageCandidates = _PlanPackageCandidateIndex
LEGACY_EXPORT_KEYS = {
    "format",
    "digest",
    "highest_day",
    "feed_token",
    "scanner_token",
    "ops_token",
    "used_tokens",
    "teams",
    "deployments",
    "releases",
    "advisories",
    "open_exposures",
    "scans",
    "changes",
    "plans",
    "idempotency_keys",
}
STAGE2_EXPORT_KEYS = LEGACY_EXPORT_KEYS | {"yanked_releases", "freezes"}
STAGE3_EXPORT_KEYS = STAGE2_EXPORT_KEYS | {"history"}
EXPORT_KEYS = STAGE3_EXPORT_KEYS | {"temporal_events", "known_floor", "scan_floor"}


def role_principal(role: str) -> str:
    return f"role:{role}"


def team_principal(team_id: str) -> str:
    return f"team:{team_id}"


def is_role_principal(principal: str, role: str) -> bool:
    return principal == role_principal(role)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def principal_team_id(principal: str) -> Optional[str]:
    prefix = "team:"
    if principal.startswith(prefix):
        return principal[len(prefix):]
    return None


def _compute_export_digest(payload: dict[str, Any], export_format: str = EXPORT_FORMAT) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(f"{export_format}:".encode("ascii") + canonical).hexdigest()


def _namespace_legacy_callers(
    teams: list[dict[str, Any]], records: list[dict[str, Any]]
) -> None:
    team_ids = {team["team_id"] for team in teams}
    role_names = {"feed", "scanner", "ops"}
    for record in records:
        caller = record["caller"]
        if caller in role_names:
            record["caller"] = role_principal(caller)
        elif caller in team_ids:
            record["caller"] = team_principal(caller)


def _upgrade_stage1_export(data: dict[str, Any]) -> dict[str, Any]:
    if set(data.keys()) != LEGACY_EXPORT_KEYS or data.get("format") != LEGACY_EXPORT_FORMAT:
        raise ValueError("invalid stage-1 export")
    digest = data.get("digest")
    payload = {key: value for key, value in data.items() if key != "digest"}
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or not digest.isascii()
        or any(char not in "0123456789abcdef" for char in digest)
        or not hmac.compare_digest(digest, _compute_export_digest(payload, LEGACY_EXPORT_FORMAT))
    ):
        raise ValueError("invalid stage-1 export digest")

    upgraded = deepcopy(data)
    upgraded["format"] = STAGE2_EXPORT_FORMAT
    for deployment in upgraded["deployments"]:
        for package in deployment["packages"]:
            package["ecosystem"] = "plain"
    for record in upgraded["releases"]:
        record["ecosystem"] = "plain"
    for record in upgraded["advisories"]:
        record["ecosystem"] = "plain"
    for record in upgraded["open_exposures"]:
        record["ecosystem"] = "plain"
    for scan in upgraded["scans"]:
        for package in scan["packages"]:
            package["ecosystem"] = "plain"
    for plan in upgraded["plans"]:
        for upgrade in plan["upgrades"]:
            upgrade["ecosystem"] = "plain"
    _namespace_legacy_callers(upgraded["teams"], upgraded["idempotency_keys"])
    upgraded["yanked_releases"] = []
    upgraded["freezes"] = []
    upgraded_payload = {key: value for key, value in upgraded.items() if key != "digest"}
    upgraded["digest"] = _compute_export_digest(upgraded_payload, STAGE2_EXPORT_FORMAT)
    return upgraded


def _upgrade_stage2_export(data: dict[str, Any]) -> dict[str, Any]:
    if set(data.keys()) != STAGE2_EXPORT_KEYS or data.get("format") != STAGE2_EXPORT_FORMAT:
        raise ValueError("invalid stage-2 export")
    digest = data.get("digest")
    payload = {key: value for key, value in data.items() if key != "digest"}
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or not digest.isascii()
        or any(char not in "0123456789abcdef" for char in digest)
        or not hmac.compare_digest(
            digest, _compute_export_digest(payload, STAGE2_EXPORT_FORMAT)
        )
    ):
        raise ValueError("invalid stage-2 export digest")

    upgraded = deepcopy(data)
    upgraded["format"] = STAGE3_EXPORT_FORMAT
    for release in upgraded["releases"]:
        if not isinstance(release, dict):
            raise ValueError("invalid stage-2 release")
        release["requires"] = []
    upgraded["history"] = {
        "floor": upgraded["highest_day"],
        "deployments": [
            {
                "deployment_id": deployment["deployment_id"],
                "criticality": deployment["criticality"],
                "windows": deepcopy(deployment["windows"]),
                "packages": deepcopy(deployment["packages"]),
                "last_scan_day": deployment["last_scan_day"],
            }
            for deployment in upgraded["deployments"]
        ],
        "open_exposures": deepcopy(upgraded["open_exposures"]),
        "advisory_ids": [item["advisory_id"] for item in upgraded["advisories"]],
        "scan_count": len(upgraded["scans"]),
        "change_count": len(upgraded["changes"]),
    }
    upgraded_payload = {key: value for key, value in upgraded.items() if key != "digest"}
    upgraded["digest"] = _compute_export_digest(upgraded_payload, STAGE3_EXPORT_FORMAT)
    return upgraded


def _upgrade_stage3_export(data: dict[str, Any]) -> dict[str, Any]:
    if set(data.keys()) != STAGE3_EXPORT_KEYS or data.get("format") != STAGE3_EXPORT_FORMAT:
        raise ValueError("invalid stage-3 export")
    digest = data.get("digest")
    payload = {key: value for key, value in data.items() if key != "digest"}
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or not digest.isascii()
        or any(char not in "0123456789abcdef" for char in digest)
        or not hmac.compare_digest(
            digest, _compute_export_digest(payload, STAGE3_EXPORT_FORMAT)
        )
    ):
        raise ValueError("invalid stage-3 export digest")

    upgraded = deepcopy(data)
    upgraded["format"] = EXPORT_FORMAT
    for advisory in upgraded["advisories"]:
        advisory["amended_day"] = None
        advisory["withdrawn_day"] = None

    events: list[dict[str, Any]] = []
    for advisory in upgraded["advisories"]:
        events.append(
            {
                "day": advisory["published_day"],
                "kind": "advisory",
                "payload": {
                    key: deepcopy(advisory[key])
                    for key in (
                        "advisory_id", "ecosystem", "package", "ranges",
                        "severity", "likelihood", "published_day",
                    )
                },
            }
        )
        if advisory["exploited_day"] is not None:
            events.append(
                {
                    "day": advisory["exploited_day"],
                    "kind": "exploited",
                    "payload": {
                        "advisory_id": advisory["advisory_id"],
                        "since": advisory["exploited_day"],
                    },
                }
            )
    for scan in upgraded["scans"]:
        events.append(
            {
                "day": scan["day"],
                "kind": "scan",
                "payload": deepcopy(scan),
            }
        )
    for release in upgraded["releases"]:
        events.append(
            {
                "day": release["day"],
                "kind": "release",
                "payload": deepcopy(release),
            }
        )
    for change in upgraded["changes"]:
        events.append(
            {
                "day": change["day"],
                "kind": "change",
                "payload": deepcopy(change),
            }
        )
    order = {"release": 0, "change": 1, "advisory": 2, "scan": 3, "exploited": 4}
    events.sort(key=lambda event: (event["day"], order[event["kind"]]))
    upgraded["temporal_events"] = [
        {"seq": index, **event} for index, event in enumerate(events, start=1)
    ]
    upgraded["known_floor"] = upgraded["highest_day"]
    upgraded["scan_floor"] = upgraded["highest_day"]
    upgraded_payload = {key: value for key, value in upgraded.items() if key != "digest"}
    upgraded["digest"] = _compute_export_digest(upgraded_payload)
    return upgraded


def default_db_path() -> str:
    """Resolve the persistent SQLite database path."""
    explicit = os.environ.get("EXPOSURE_DB_PATH")
    if explicit:
        return explicit
    data_dir = os.environ.get("EXPOSURE_DATA_DIR")
    if data_dir:
        return str(Path(data_dir) / "exposure.db")
    app_data = Path("/app/data")
    if app_data.parent.exists() and os.access(app_data.parent, os.W_OK):
        return str(app_data / "exposure.db")
    return str(Path.cwd() / "data" / "exposure.db")


@dataclass
class ServiceState:
    """In-memory mirror of persisted service state."""

    teams: dict[str, Team] = field(default_factory=dict)
    deployments: dict[str, Deployment] = field(default_factory=dict)
    releases: dict[tuple[str, str, str], Release] = field(default_factory=dict)
    releases_by_package: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    advisories: dict[str, Advisory] = field(default_factory=dict)
    advisories_by_package: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    open_exposures: dict[tuple[str, str], OpenExposure] = field(default_factory=dict)
    scans: list[Scan] = field(default_factory=list)
    changes: list[Change] = field(default_factory=list)
    plans: dict[int, Plan] = field(default_factory=dict)
    idempotency_keys: dict[tuple[str, str], IdempotencyRecord] = field(default_factory=dict)
    yanked_releases: dict[tuple[str, str, str], Yank] = field(default_factory=dict)
    freezes: list[Freeze] = field(default_factory=list)
    highest_day: int = 0
    history_floor: int = 0
    history_deployments: dict[str, dict[str, Any]] = field(default_factory=dict)
    history_open_exposures: dict[tuple[str, str], OpenExposure] = field(default_factory=dict)
    history_advisory_ids: set[str] = field(default_factory=set)
    history_scan_count: int = 0
    history_change_count: int = 0
    temporal_events: list[dict[str, Any]] = field(default_factory=list)
    known_floor: int = 0
    scan_floor: int = 0
    feed_token: str = ""
    scanner_token: str = ""
    ops_token: str = ""
    token_to_caller: dict[str, str] = field(default_factory=dict)
    used_tokens: set[str] = field(default_factory=set)

    def rebuild_indexes(self) -> None:
        self.advisories_by_package = {}
        for adv_id, adv in self.advisories.items():
            self.advisories_by_package.setdefault((adv.ecosystem, adv.package), []).append(adv_id)
        self.releases_by_package = {}
        for ecosystem, package, version in self.releases.keys():
            self.releases_by_package.setdefault((ecosystem, package), []).append(version)
        for (ecosystem, _), versions in self.releases_by_package.items():
            versions.sort(key=cmp_to_key(lambda a, b: version_compare(a, b, ecosystem)))
        self.token_to_caller = {}
        if self.feed_token:
            self.token_to_caller[self.feed_token] = role_principal("feed")
        if self.scanner_token:
            self.token_to_caller[self.scanner_token] = role_principal("scanner")
        if self.ops_token:
            self.token_to_caller[self.ops_token] = role_principal("ops")
        for team_id, team in self.teams.items():
            self.token_to_caller[team.token] = team_principal(team_id)

    def get_release(self, ecosystem: str, package: str, version: str) -> Optional[Release]:
        versions = self.releases_by_package.get((ecosystem, package), [])
        low, high = 0, len(versions)
        while low < high:
            middle = (low + high) // 2
            if version_compare(versions[middle], version, ecosystem) < 0:
                low = middle + 1
            else:
                high = middle
        if low < len(versions) and version_compare(versions[low], version, ecosystem) == 0:
            return self.releases[(ecosystem, package, versions[low])]
        return None

    def capture_history_anchor(self, floor: int) -> None:
        self.history_floor = floor
        self.history_deployments = {
            deployment_id: {
                "criticality": deployment.criticality,
                "windows": list(deployment.windows),
                "packages": [dict(package) for package in deployment.packages],
                "last_scan_day": deployment.last_scan_day,
            }
            for deployment_id, deployment in self.deployments.items()
        }
        self.history_open_exposures = deepcopy(self.open_exposures)
        self.history_advisory_ids = set(self.advisories)
        self.history_scan_count = len(self.scans)
        self.history_change_count = len(self.changes)

    def history_to_dict(self) -> dict[str, Any]:
        return {
            "floor": self.history_floor,
            "deployments": [
                {"deployment_id": deployment_id, **deepcopy(record)}
                for deployment_id, record in sorted(self.history_deployments.items())
            ],
            "open_exposures": [
                {
                    "deployment_id": exposure.deployment_id,
                    "advisory_id": exposure.advisory_id,
                    "ecosystem": exposure.ecosystem,
                    "package": exposure.package,
                    "version": exposure.version,
                    "opened_day": exposure.opened_day,
                    "fix_by": exposure.fix_by,
                }
                for exposure in sorted(
                    self.history_open_exposures.values(),
                    key=lambda item: (item.deployment_id, item.advisory_id),
                )
            ],
            "advisory_ids": sorted(self.history_advisory_ids),
            "scan_count": self.history_scan_count,
            "change_count": self.history_change_count,
        }

    def to_export_dict(self) -> dict[str, Any]:
        payload = {
            "format": EXPORT_FORMAT,
            "highest_day": self.highest_day,
            "feed_token": self.feed_token,
            "scanner_token": self.scanner_token,
            "ops_token": self.ops_token,
            "used_tokens": sorted(self.used_tokens),
            "teams": [
                {"team_id": t.team_id, "token": t.token}
                for t in sorted(self.teams.values(), key=lambda x: x.team_id)
            ],
            "deployments": [
                {
                    "deployment_id": d.deployment_id,
                    "team_id": d.team_id,
                    "criticality": d.criticality,
                    "windows": list(d.windows),
                    "packages": [dict(p) for p in d.packages],
                    "last_scan_day": d.last_scan_day,
                }
                for d in sorted(self.deployments.values(), key=lambda x: x.deployment_id)
            ],
            "releases": [
                {
                    "ecosystem": self.releases[(ecosystem, package, version)].ecosystem,
                    "package": self.releases[(ecosystem, package, version)].package,
                    "version": version,
                    "day": self.releases[(ecosystem, package, version)].day,
                    "requires": [
                        {"package": item["package"], "range": dict(item["range"])}
                        for item in self.releases[(ecosystem, package, version)].requires
                    ],
                }
                for ecosystem, package in sorted(self.releases_by_package)
                for version in self.releases_by_package[(ecosystem, package)]
            ],
            "advisories": [
                {
                    "advisory_id": a.advisory_id,
                    "ecosystem": a.ecosystem,
                    "package": a.package,
                    "ranges": [dict(r) for r in a.ranges],
                    "severity": a.severity,
                    "likelihood": a.likelihood,
                    "published_day": a.published_day,
                    "exploited_day": a.exploited_day,
                    "amended_day": a.amended_day,
                    "withdrawn_day": a.withdrawn_day,
                }
                for a in sorted(self.advisories.values(), key=lambda x: x.advisory_id)
            ],
            "open_exposures": [
                {
                    "deployment_id": e.deployment_id,
                    "advisory_id": e.advisory_id,
                    "ecosystem": e.ecosystem,
                    "package": e.package,
                    "version": e.version,
                    "opened_day": e.opened_day,
                    "fix_by": e.fix_by,
                }
                for e in sorted(self.open_exposures.values(), key=lambda x: (x.deployment_id, x.advisory_id))
            ],
            "scans": [
                {
                    "deployment_id": s.deployment_id,
                    "day": s.day,
                    "packages": [dict(p) for p in s.packages],
                }
                for s in self.scans
            ],
            "changes": [
                {
                    "deployment_id": c.deployment_id,
                    "day": c.day,
                    "criticality": c.criticality,
                    "windows": list(c.windows) if c.windows is not None else None,
                }
                for c in self.changes
            ],
            "plans": [
                {
                    "day": p.day,
                    "slots": p.slots,
                    "upgrades": [dict(u) for u in p.upgrades],
                }
                for p in sorted(self.plans.values(), key=lambda x: x.day)
            ],
            "yanked_releases": [
                {
                    "ecosystem": yank.ecosystem,
                    "package": yank.package,
                    "version": yank.version,
                    "day": yank.day,
                }
                for yank in sorted(
                    self.yanked_releases.values(),
                    key=lambda x: (x.ecosystem, x.package, x.version),
                )
            ],
            "freezes": [
                {
                    "deployment_id": freeze.deployment_id,
                    "from": freeze.from_day,
                    "until": freeze.until,
                    "day": freeze.day,
                }
                for freeze in self.freezes
            ],
            "idempotency_keys": [
                {
                    "caller": rec.caller,
                    "key": rec.key,
                    "path": rec.path,
                    "body_hash": rec.body_hash,
                    "response_status": rec.response_status,
                    "response_body": rec.response_body,
                }
                for rec in sorted(self.idempotency_keys.values(), key=lambda x: (x.caller, x.key))
            ],
            "history": self.history_to_dict(),
            "temporal_events": deepcopy(self.temporal_events),
            "known_floor": self.known_floor,
            "scan_floor": self.scan_floor,
        }
        payload["digest"] = _compute_export_digest(payload)
        return payload

    @classmethod
    def from_export_dict(cls, data: Any) -> "ServiceState":
        if not isinstance(data, dict):
            raise ValueError("import root must be object")
        if data.get("format") == LEGACY_EXPORT_FORMAT:
            data = _upgrade_stage1_export(data)
        if isinstance(data, dict) and data.get("format") == STAGE2_EXPORT_FORMAT:
            data = _upgrade_stage2_export(data)
        if isinstance(data, dict) and data.get("format") == STAGE3_EXPORT_FORMAT:
            data = _upgrade_stage3_export(data)
        if set(data.keys()) != EXPORT_KEYS:
            raise ValueError("unexpected or missing import keys")
        if data["format"] != EXPORT_FORMAT:
            raise ValueError("invalid export format")
        digest = data["digest"]
        if not isinstance(digest, str):
            raise ValueError("invalid export digest")
        if (
            len(digest) != 64
            or not digest.isascii()
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise ValueError("invalid export digest")
        payload_without_digest = {k: v for k, v in data.items() if k != "digest"}
        expected_digest = _compute_export_digest(payload_without_digest)
        if not hmac.compare_digest(digest, expected_digest):
            raise ValueError("export digest mismatch")

        def _is_int(x: Any) -> bool:
            return isinstance(x, int) and not isinstance(x, bool)

        highest_day = data["highest_day"]
        if not _is_int(highest_day) or highest_day < 0:
            raise ValueError("invalid highest_day")
        known_floor = data["known_floor"]
        scan_floor = data["scan_floor"]
        if (
            not _is_int(known_floor)
            or not _is_int(scan_floor)
            or not (0 <= known_floor <= highest_day)
            or not (0 <= scan_floor <= highest_day)
        ):
            raise ValueError("invalid Stage 4 history floors")

        for tk in ("feed_token", "scanner_token", "ops_token"):
            val = data[tk]
            if not isinstance(val, str):
                raise ValueError("invalid token")

        state = cls()
        state.highest_day = highest_day
        state.known_floor = known_floor
        state.scan_floor = scan_floor
        state.feed_token = data["feed_token"]
        state.scanner_token = data["scanner_token"]
        state.ops_token = data["ops_token"]
        temporal_events = data["temporal_events"]
        if not isinstance(temporal_events, list):
            raise ValueError("invalid temporal_events")
        previous_seq = 0
        for event in temporal_events:
            if not isinstance(event, dict) or set(event.keys()) != {
                "seq", "day", "kind", "payload"
            }:
                raise ValueError("invalid temporal event")
            seq = event["seq"]
            event_day = event["day"]
            kind = event["kind"]
            payload = event["payload"]
            if (
                not _is_int(seq)
                or seq <= previous_seq
                or not _is_int(event_day)
                or not (0 <= event_day <= highest_day)
                or kind not in {
                    "request", "release", "advisory", "amendment", "withdrawal",
                    "exploited", "scan", "change", "acceptance",
                }
                or not isinstance(payload, dict)
                or "accepted_day" in payload
                and (
                    not _is_int(payload["accepted_day"])
                    or not (0 <= payload["accepted_day"] <= highest_day)
                )
            ):
                raise ValueError("invalid temporal event fields")
            previous_seq = seq
            state.temporal_events.append(deepcopy(event))

        used_tokens = data["used_tokens"]
        if not isinstance(used_tokens, list) or not all(isinstance(t, str) and len(t) >= 1 for t in used_tokens):
            raise ValueError("invalid used_tokens")
        state.used_tokens = set(used_tokens)

        teams_raw = data["teams"]
        if not isinstance(teams_raw, list):
            raise ValueError("invalid teams")
        for item in teams_raw:
            if not isinstance(item, dict) or set(item.keys()) != {"team_id", "token"}:
                raise ValueError("invalid team")
            tid = validate_id(item["team_id"])
            tok = item["token"]
            if not isinstance(tok, str) or not tok or tid in state.teams:
                raise ValueError("invalid team entry")
            state.teams[tid] = Team(team_id=tid, token=tok)

        active_tokens: list[str] = []
        for tok in (state.feed_token, state.scanner_token, state.ops_token):
            if tok:
                active_tokens.append(tok)
        for t in state.teams.values():
            active_tokens.append(t.token)
        if len(set(active_tokens)) != len(active_tokens):
            raise ValueError("duplicate active tokens")
        if any(tok not in state.used_tokens for tok in active_tokens):
            raise ValueError("active token missing from used_tokens")

        deps_raw = data["deployments"]
        if not isinstance(deps_raw, list):
            raise ValueError("invalid deployments")
        for item in deps_raw:
            if not isinstance(item, dict) or set(item.keys()) != {
                "deployment_id",
                "team_id",
                "criticality",
                "windows",
                "packages",
                "last_scan_day",
            }:
                raise ValueError("invalid deployment")
            did = validate_id(item["deployment_id"])
            tid = validate_id(item["team_id"])
            if tid not in state.teams or did in state.deployments:
                raise ValueError("invalid deployment refs")
            crit = item["criticality"]
            if not _is_int(crit) or not (1 <= crit <= 5):
                raise ValueError("invalid criticality")
            wins = item["windows"]
            if (
                not isinstance(wins, list)
                or not wins
                or not all(_is_int(w) and 0 <= w <= 6 for w in wins)
                or len(set(wins)) != len(wins)
            ):
                raise ValueError("invalid windows")
            pkgs_raw = item["packages"]
            if not isinstance(pkgs_raw, list):
                raise ValueError("invalid packages")
            pkgs: list[dict[str, str]] = []
            seen_pkgs: set[tuple[str, str]] = set()
            for p in pkgs_raw:
                if not isinstance(p, dict) or set(p.keys()) != {"ecosystem", "package", "version"}:
                    raise ValueError("invalid deployment package")
                ecosystem = validate_ecosystem(p["ecosystem"])
                pname = validate_package_name(p["package"])
                pver = validate_version(p["version"], ecosystem)
                package_key = (ecosystem, pname)
                if package_key in seen_pkgs:
                    raise ValueError("duplicate package in deployment")
                seen_pkgs.add(package_key)
                pkgs.append({"ecosystem": ecosystem, "package": pname, "version": pver})
            lsd = item["last_scan_day"]
            if lsd is not None and (not _is_int(lsd) or lsd < 0 or lsd > highest_day):
                raise ValueError("invalid last_scan_day")
            state.deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=sorted(wins),
                packages=sorted(pkgs, key=lambda x: (x["ecosystem"], x["package"])),
                last_scan_day=lsd,
            )

        releases_raw = data["releases"]
        if not isinstance(releases_raw, list):
            raise ValueError("invalid releases")
        for item in releases_raw:
            if not isinstance(item, dict) or set(item.keys()) != {
                "ecosystem", "package", "version", "day", "requires"
            }:
                raise ValueError("invalid release")
            ecosystem = validate_ecosystem(item["ecosystem"])
            pkg = validate_package_name(item["package"])
            ver = validate_version(item["version"], ecosystem)
            day = item["day"]
            if not _is_int(day) or day < 0 or day > highest_day:
                raise ValueError("invalid release day")
            requires_raw = item["requires"]
            if not isinstance(requires_raw, list) or len(requires_raw) > 10:
                raise ValueError("invalid release requirements")
            requires: list[dict[str, Any]] = []
            seen_requirements: set[str] = set()
            for requirement in requires_raw:
                if not isinstance(requirement, dict) or set(requirement.keys()) != {
                    "package", "range"
                }:
                    raise ValueError("invalid release requirement")
                required_package = validate_package_name(requirement["package"])
                if required_package == pkg or required_package in seen_requirements:
                    raise ValueError("invalid or duplicate required package")
                seen_requirements.add(required_package)
                range_model = RangeModel.model_validate(requirement["range"])
                if range_model.introduced is not None:
                    validate_version(range_model.introduced, ecosystem)
                if range_model.fixed is not None:
                    validate_version(range_model.fixed, ecosystem)
                if (
                    range_model.introduced is not None
                    and range_model.fixed is not None
                    and version_compare(
                        range_model.introduced, range_model.fixed, ecosystem
                    ) >= 0
                ):
                    raise ValueError("invalid required version range")
                requires.append(
                    {
                        "package": required_package,
                        "range": {
                            "introduced": range_model.introduced,
                            "fixed": range_model.fixed,
                        },
                    }
                )
            package_key = (ecosystem, pkg)
            if any(
                version_compare(existing, ver, ecosystem) == 0
                for existing in state.releases_by_package.get(package_key, [])
            ):
                raise ValueError("duplicate release")
            state.releases[(ecosystem, pkg, ver)] = Release(
                package=pkg,
                version=ver,
                day=day,
                ecosystem=ecosystem,
                requires=requires,
            )
            state.releases_by_package.setdefault(package_key, []).append(ver)

        advs_raw = data["advisories"]
        if not isinstance(advs_raw, list):
            raise ValueError("invalid advisories")
        for item in advs_raw:
            if not isinstance(item, dict) or set(item.keys()) != {
                "advisory_id",
                "ecosystem",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
                "amended_day",
                "withdrawn_day",
            }:
                raise ValueError("invalid advisory")
            aid = validate_id(item["advisory_id"])
            ecosystem = validate_ecosystem(item["ecosystem"])
            pkg = validate_package_name(item["package"])
            if aid in state.advisories:
                raise ValueError("duplicate advisory")
            ranges_raw = item["ranges"]
            if not isinstance(ranges_raw, list) or not (1 <= len(ranges_raw) <= 10):
                raise ValueError("invalid ranges")
            ranges: list[dict[str, Optional[str]]] = []
            for r in ranges_raw:
                rm = RangeModel.model_validate(r)
                if rm.introduced is not None:
                    validate_version(rm.introduced, ecosystem)
                if rm.fixed is not None:
                    validate_version(rm.fixed, ecosystem)
                if (
                    rm.introduced is not None
                    and rm.fixed is not None
                    and version_compare(rm.introduced, rm.fixed, ecosystem) >= 0
                ):
                    raise ValueError("invalid advisory range")
                ranges.append({"introduced": rm.introduced, "fixed": rm.fixed})
            sev = item["severity"]
            lik = item["likelihood"]
            pday = item["published_day"]
            eday = item["exploited_day"]
            if not _is_int(sev) or not (0 <= sev <= 100):
                raise ValueError("invalid severity")
            if not _is_int(lik) or not (0 <= lik <= 1000):
                raise ValueError("invalid likelihood")
            if not _is_int(pday) or pday < 0 or pday > highest_day:
                raise ValueError("invalid published_day")
            if eday is not None and (not _is_int(eday) or eday < 0 or eday > highest_day):
                raise ValueError("invalid exploited_day")
            amended_day = item["amended_day"]
            withdrawn_day = item["withdrawn_day"]
            if amended_day is not None and (
                not _is_int(amended_day) or not (pday <= amended_day <= highest_day)
            ):
                raise ValueError("invalid amended_day")
            if withdrawn_day is not None and (
                not _is_int(withdrawn_day) or not (pday <= withdrawn_day <= highest_day)
            ):
                raise ValueError("invalid withdrawn_day")
            state.advisories[aid] = Advisory(
                advisory_id=aid,
                package=pkg,
                ranges=ranges,
                severity=sev,
                likelihood=lik,
                published_day=pday,
                exploited_day=eday,
                ecosystem=ecosystem,
                amended_day=amended_day,
                withdrawn_day=withdrawn_day,
            )

        exps_raw = data["open_exposures"]
        if not isinstance(exps_raw, list):
            raise ValueError("invalid open_exposures")
        for item in exps_raw:
            if not isinstance(item, dict) or set(item.keys()) != {
                "deployment_id",
                "advisory_id",
                "ecosystem",
                "package",
                "version",
                "opened_day",
                "fix_by",
            }:
                raise ValueError("invalid open_exposure")
            did = validate_id(item["deployment_id"])
            aid = validate_id(item["advisory_id"])
            ecosystem = validate_ecosystem(item["ecosystem"])
            pkg = validate_package_name(item["package"])
            ver = validate_version(item["version"], ecosystem)
            oday = item["opened_day"]
            fby = item["fix_by"]
            if did not in state.deployments or aid not in state.advisories:
                raise ValueError("invalid open_exposure refs")
            if not _is_int(oday) or oday < 0 or oday > highest_day or not _is_int(fby):
                raise ValueError("invalid open_exposure days")
            state.open_exposures[(did, aid)] = OpenExposure(
                deployment_id=did,
                advisory_id=aid,
                package=pkg,
                version=ver,
                opened_day=oday,
                fix_by=fby,
                ecosystem=ecosystem,
            )

        scans_raw = data["scans"]
        if not isinstance(scans_raw, list):
            raise ValueError("invalid scans")
        for item in scans_raw:
            if not isinstance(item, dict) or set(item.keys()) != {"deployment_id", "day", "packages"}:
                raise ValueError("invalid scan")
            did = validate_id(item["deployment_id"])
            day = item["day"]
            if not _is_int(day) or day < 0 or day > highest_day:
                raise ValueError("invalid scan day")
            pkgs_raw = item["packages"]
            if not isinstance(pkgs_raw, list):
                raise ValueError("invalid scan packages")
            pkgs = []
            for p in pkgs_raw:
                if not isinstance(p, dict) or set(p.keys()) != {"ecosystem", "package", "version"}:
                    raise ValueError("invalid scan package")
                ecosystem = validate_ecosystem(p["ecosystem"])
                pkgs.append(
                    {
                        "ecosystem": ecosystem,
                        "package": validate_package_name(p["package"]),
                        "version": validate_version(p["version"], ecosystem),
                    }
                )
            state.scans.append(Scan(deployment_id=did, day=day, packages=pkgs))

        changes_raw = data["changes"]
        if not isinstance(changes_raw, list):
            raise ValueError("invalid changes")
        for item in changes_raw:
            if not isinstance(item, dict) or set(item.keys()) != {"deployment_id", "day", "criticality", "windows"}:
                raise ValueError("invalid change")
            did = validate_id(item["deployment_id"])
            day = item["day"]
            crit = item["criticality"]
            wins = item["windows"]
            if not _is_int(day) or day < 0 or day > highest_day:
                raise ValueError("invalid change day")
            if crit is not None and (not _is_int(crit) or not (1 <= crit <= 5)):
                raise ValueError("invalid change criticality")
            if wins is not None and (
                not isinstance(wins, list)
                or not wins
                or not all(_is_int(w) and 0 <= w <= 6 for w in wins)
                or len(set(wins)) != len(wins)
            ):
                raise ValueError("invalid change windows")
            state.changes.append(Change(deployment_id=did, day=day, criticality=crit, windows=wins))

        plans_raw = data["plans"]
        if not isinstance(plans_raw, list):
            raise ValueError("invalid plans")
        for item in plans_raw:
            if not isinstance(item, dict) or set(item.keys()) != {"day", "slots", "upgrades"}:
                raise ValueError("invalid plan")
            day = item["day"]
            slots = item["slots"]
            if not _is_int(day) or day < 0 or day > highest_day:
                raise ValueError("invalid plan day")
            if not _is_int(slots) or not (0 <= slots <= 1000):
                raise ValueError("invalid plan slots")
            upgrades_raw = item["upgrades"]
            if not isinstance(upgrades_raw, list):
                raise ValueError("invalid plan upgrades")
            upgrades: list[dict[str, str]] = []
            for u in upgrades_raw:
                if not isinstance(u, dict) or set(u.keys()) != {
                    "deployment_id", "ecosystem", "package", "version"
                }:
                    raise ValueError("invalid upgrade")
                ecosystem = validate_ecosystem(u["ecosystem"])
                upgrades.append(
                    {
                        "deployment_id": validate_id(u["deployment_id"]),
                        "ecosystem": ecosystem,
                        "package": validate_package_name(u["package"]),
                        "version": validate_version(u["version"], ecosystem),
                    }
                )
            state.plans[day] = Plan(day=day, slots=slots, upgrades=upgrades)

        state.rebuild_indexes()

        yanks_raw = data["yanked_releases"]
        if not isinstance(yanks_raw, list):
            raise ValueError("invalid yanked_releases")
        for item in yanks_raw:
            if not isinstance(item, dict) or set(item.keys()) != {
                "ecosystem", "package", "version", "day"
            }:
                raise ValueError("invalid yanked release")
            ecosystem = validate_ecosystem(item["ecosystem"])
            package = validate_package_name(item["package"])
            version = validate_version(item["version"], ecosystem)
            day = item["day"]
            release = state.get_release(ecosystem, package, version)
            if (
                release is None
                or release.version != version
                or not _is_int(day)
                or day < 0
                or day > highest_day
            ):
                raise ValueError("invalid yanked release")
            key = (ecosystem, package, release.version)
            if key in state.yanked_releases:
                raise ValueError("duplicate yanked release")
            state.yanked_releases[key] = Yank(
                ecosystem=ecosystem, package=package, version=release.version, day=day
            )

        freezes_raw = data["freezes"]
        if not isinstance(freezes_raw, list):
            raise ValueError("invalid freezes")
        for item in freezes_raw:
            if not isinstance(item, dict) or set(item.keys()) != {
                "deployment_id", "from", "until", "day"
            }:
                raise ValueError("invalid freeze")
            deployment_id = validate_id(item["deployment_id"])
            from_day, until, day = item["from"], item["until"], item["day"]
            if (
                deployment_id not in state.deployments
                or not all(_is_int(value) for value in (from_day, until, day))
                or day < 0
                or day > highest_day
                or from_day < day
                or until < from_day
            ):
                raise ValueError("invalid freeze")
            state.freezes.append(
                Freeze(deployment_id=deployment_id, from_day=from_day, until=until, day=day)
            )

        idem_raw = data["idempotency_keys"]
        if not isinstance(idem_raw, list):
            raise ValueError("invalid idempotency_keys")
        for item in idem_raw:
            if not isinstance(item, dict) or set(item.keys()) != {
                "caller",
                "key",
                "path",
                "body_hash",
                "response_status",
                "response_body",
            }:
                raise ValueError("invalid idempotency record")
            caller = item["caller"]
            key = validate_idempotency_key(item["key"])
            path = item["path"]
            bhash = item["body_hash"]
            rstatus = item["response_status"]
            rbody = item["response_body"]
            if (
                not isinstance(caller, str)
                or not caller
                or not isinstance(path, str)
                or not isinstance(bhash, str)
                or not _is_int(rstatus)
                or not isinstance(rbody, dict)
            ):
                raise ValueError("invalid idempotency fields")
            state.idempotency_keys[(caller, key)] = IdempotencyRecord(
                key=key,
                caller=caller,
                path=path,
                body_hash=bhash,
                response_status=rstatus,
                response_body=rbody,
            )

        state.rebuild_indexes()

        history = data["history"]
        if not isinstance(history, dict) or set(history.keys()) != {
            "floor",
            "deployments",
            "open_exposures",
            "advisory_ids",
            "scan_count",
            "change_count",
        }:
            raise ValueError("invalid history anchor")
        floor = history["floor"]
        if not _is_int(floor) or not (0 <= floor <= highest_day):
            raise ValueError("invalid history floor")
        state.history_floor = floor

        history_deployments = history["deployments"]
        if not isinstance(history_deployments, list):
            raise ValueError("invalid history deployments")
        for item in history_deployments:
            if not isinstance(item, dict) or set(item.keys()) != {
                "deployment_id",
                "criticality",
                "windows",
                "packages",
                "last_scan_day",
            }:
                raise ValueError("invalid history deployment")
            deployment_id = validate_id(item["deployment_id"])
            criticality = item["criticality"]
            windows = item["windows"]
            last_scan_day = item["last_scan_day"]
            if (
                deployment_id not in state.deployments
                or deployment_id in state.history_deployments
                or not _is_int(criticality)
                or not (1 <= criticality <= 5)
                or not isinstance(windows, list)
                or not windows
                or not all(_is_int(window) and 0 <= window <= 6 for window in windows)
                or len(set(windows)) != len(windows)
                or (
                    last_scan_day is not None
                    and (not _is_int(last_scan_day) or not (0 <= last_scan_day <= floor))
                )
            ):
                raise ValueError("invalid history deployment fields")
            packages_raw = item["packages"]
            if not isinstance(packages_raw, list):
                raise ValueError("invalid history deployment packages")
            packages: list[dict[str, str]] = []
            seen_packages: set[tuple[str, str]] = set()
            for package_item in packages_raw:
                if not isinstance(package_item, dict) or set(package_item.keys()) != {
                    "ecosystem", "package", "version"
                }:
                    raise ValueError("invalid history deployment package")
                ecosystem = validate_ecosystem(package_item["ecosystem"])
                package = validate_package_name(package_item["package"])
                version = validate_version(package_item["version"], ecosystem)
                package_key = (ecosystem, package)
                release = state.get_release(ecosystem, package, version)
                if (
                    package_key in seen_packages
                    or release is None
                    or release.day > floor
                    or last_scan_day is None
                ):
                    raise ValueError("invalid history deployment package reference")
                seen_packages.add(package_key)
                packages.append(
                    {"ecosystem": ecosystem, "package": package, "version": version}
                )
            state.history_deployments[deployment_id] = {
                "criticality": criticality,
                "windows": sorted(windows),
                "packages": sorted(packages, key=lambda package: (package["ecosystem"], package["package"])),
                "last_scan_day": last_scan_day,
            }
        if set(state.history_deployments) != set(state.deployments):
            raise ValueError("history deployment set mismatch")

        history_advisory_ids = history["advisory_ids"]
        if (
            not isinstance(history_advisory_ids, list)
            or not all(isinstance(advisory_id, str) for advisory_id in history_advisory_ids)
            or len(set(history_advisory_ids)) != len(history_advisory_ids)
            or not set(history_advisory_ids).issubset(state.advisories)
        ):
            raise ValueError("invalid history advisory ids")
        state.history_advisory_ids = set(history_advisory_ids)
        for advisory_id in state.history_advisory_ids:
            if state.advisories[advisory_id].published_day > floor:
                raise ValueError("history contains a future advisory")

        history_open_exposures = history["open_exposures"]
        if not isinstance(history_open_exposures, list):
            raise ValueError("invalid history exposures")
        for item in history_open_exposures:
            if not isinstance(item, dict) or set(item.keys()) != {
                "deployment_id",
                "advisory_id",
                "ecosystem",
                "package",
                "version",
                "opened_day",
                "fix_by",
            }:
                raise ValueError("invalid history exposure")
            deployment_id = validate_id(item["deployment_id"])
            advisory_id = validate_id(item["advisory_id"])
            ecosystem = validate_ecosystem(item["ecosystem"])
            package = validate_package_name(item["package"])
            version = validate_version(item["version"], ecosystem)
            opened_day = item["opened_day"]
            fix_by = item["fix_by"]
            exposure_key = (deployment_id, advisory_id)
            baseline_packages = state.history_deployments.get(deployment_id, {}).get(
                "packages", []
            )
            baseline_package = next(
                (
                    package_item
                    for package_item in baseline_packages
                    if (package_item["ecosystem"], package_item["package"])
                    == (ecosystem, package)
                ),
                None,
            )
            advisory = state.advisories.get(advisory_id)
            if (
                exposure_key in state.history_open_exposures
                or deployment_id not in state.deployments
                or advisory_id not in state.history_advisory_ids
                or advisory is None
                or advisory.ecosystem != ecosystem
                or advisory.package != package
                or baseline_package is None
                or baseline_package["version"] != version
                or not version_in_any_range(version, advisory.ranges, ecosystem)
                or not _is_int(opened_day)
                or not (advisory.published_day <= opened_day <= floor)
                or not _is_int(fix_by)
                or fix_by != compute_fix_by(opened_day, advisory.severity)
            ):
                raise ValueError("invalid history exposure fields")
            state.history_open_exposures[exposure_key] = OpenExposure(
                deployment_id=deployment_id,
                advisory_id=advisory_id,
                ecosystem=ecosystem,
                package=package,
                version=version,
                opened_day=opened_day,
                fix_by=fix_by,
            )

        scan_count = history["scan_count"]
        change_count = history["change_count"]
        if (
            not _is_int(scan_count)
            or not (0 <= scan_count <= len(state.scans))
            or not _is_int(change_count)
            or not (0 <= change_count <= len(state.changes))
        ):
            raise ValueError("invalid history event counts")
        state.history_scan_count = scan_count
        state.history_change_count = change_count

        # Cross-entity semantic consistency checks
        for dep in state.deployments.values():
            if dep.last_scan_day is None and dep.packages:
                raise ValueError("unscanned deployment cannot have packages")
            for p in dep.packages:
                rel = state.get_release(p["ecosystem"], p["package"], p["version"])
                if rel is None or (dep.last_scan_day is not None and rel.day > dep.last_scan_day):
                    raise ValueError("deployment runs unreleased package version")

        for adv in state.advisories.values():
            if adv.exploited_day is not None and adv.exploited_day < adv.published_day:
                raise ValueError("exploited_day precedes published_day")

        expected_exposures: dict[tuple[str, str], tuple[str, str, str]] = {}
        for dep in state.deployments.values():
            for p in dep.packages:
                package_key = (p["ecosystem"], p["package"])
                for aid in state.advisories_by_package.get(package_key, []):
                    adv = state.advisories[aid]
                    if adv.withdrawn_day is None and version_in_any_range(
                        p["version"], adv.ranges, adv.ecosystem
                    ):
                        expected_exposures[(dep.deployment_id, aid)] = (
                            p["ecosystem"], p["package"], p["version"]
                        )

        if set(state.open_exposures.keys()) != set(expected_exposures.keys()):
            raise ValueError("open_exposures inconsistent with deployments and advisories")

        for (did, aid), exp in state.open_exposures.items():
            expected_ecosystem, expected_pkg, expected_ver = expected_exposures[(did, aid)]
            adv = state.advisories[aid]
            dep = state.deployments[did]
            if (
                exp.ecosystem != expected_ecosystem
                or exp.package != expected_pkg
                or exp.version != expected_ver
                or adv.ecosystem != exp.ecosystem
            ):
                raise ValueError("open_exposure package/version mismatch")
            if exp.fix_by != compute_fix_by(exp.opened_day, adv.severity):
                raise ValueError("open_exposure fix_by mismatch")
            if exp.opened_day < adv.published_day or dep.last_scan_day is None:
                raise ValueError("open_exposure opened_day inconsistent")

        for s in state.scans:
            if s.deployment_id not in state.deployments:
                raise ValueError("scan references unknown deployment")
            seen_scan_pkgs: set[tuple[str, str]] = set()
            for p in s.packages:
                package_key = (p["ecosystem"], p["package"])
                if package_key in seen_scan_pkgs:
                    raise ValueError("duplicate package in scan")
                seen_scan_pkgs.add(package_key)
                rel = state.get_release(p["ecosystem"], p["package"], p["version"])
                if rel is None or rel.day > s.day:
                    raise ValueError("scan references unreleased package version")

        for c in state.changes:
            if c.deployment_id not in state.deployments or (c.criticality is None and c.windows is None):
                raise ValueError("invalid change record")

        for plan in state.plans.values():
            slot_keys: set[tuple[str, ...]] = set()
            if not plan.upgrades:
                slot_count = 0
            else:
                slot_count = 0
            seen_upgs: set[tuple[str, str, str]] = set()
            for u in plan.upgrades:
                if u["deployment_id"] not in state.deployments:
                    raise ValueError("plan references unknown deployment")
                package_key = (u["deployment_id"], u["ecosystem"], u["package"])
                if package_key in seen_upgs:
                    raise ValueError("duplicate deployment/package in plan")
                seen_upgs.add(package_key)
                rel = state.get_release(u["ecosystem"], u["package"], u["version"])
                if rel is None or rel.day > plan.day or rel.version != u["version"]:
                    raise ValueError("plan references unreleased package version")
                if u["ecosystem"] == "plain":
                    slot_keys.add(("plain", u["deployment_id"], u["package"]))
                else:
                    slot_keys.add((u["ecosystem"], u["package"], u["version"]))
            slot_count = len(slot_keys)
            if slot_count > plan.slots:
                raise ValueError("plan exceeds slots")

        return state


class Storage:
    """Thread-safe, crash-safe SQLite-backed storage for the Exposure service."""

    def __init__(self, db_path: Optional[str] = None):
        self._db_path = db_path or default_db_path()
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._query_cache: Optional[dict[str, Any]] = None
        self._plan_event_days: Optional[tuple[int, ...]] = None
        self._plan_score_event_days: Optional[tuple[int, ...]] = None
        self._plan_cache: dict[
            tuple[int, int, int, frozenset[str]],
            tuple[tuple[str, str, str, str], ...],
        ] = {}
        self._plan_rank_cache: dict[
            int, dict[_PlanPackageSignature, _PlanPackageCandidates]
        ] = {}
        self._plan_candidate_index_cache: dict[
            _PlanPackageSignature, _PlanPackageCandidateIndex
        ] = {}
        self._plan_release_cache: dict[
            tuple[str, str, str], _PlanReleaseCatalog
        ] = {}
        self._plan_release_start_cache: dict[tuple[str, str, str], int] = {}
        self._plan_base_packages: Optional[
            dict[tuple[str, str, str], _PlanPackageRanks]
        ] = None
        self._plan_package_signatures: Optional[
            dict[tuple[str, str, str], _PlanPackageSignature]
        ] = None
        self._plan_only_plain = True
        self._conn = sqlite3.connect(
            self._db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()
        self._state = self._load_from_db()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS used_tokens (
                token TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY,
                token TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                packages_json TEXT NOT NULL,
                last_scan_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS releases (
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                requires_json TEXT NOT NULL DEFAULT '[]',
                PRIMARY KEY (ecosystem, package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL,
                exploited_day INTEGER,
                amended_day INTEGER,
                withdrawn_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS open_exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            CREATE TABLE IF NOT EXISTS scans (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                deployment_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                packages_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS changes (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                deployment_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                criticality INTEGER,
                windows_json TEXT
            );
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS yanked_releases (
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (ecosystem, package, version)
            );
            CREATE TABLE IF NOT EXISTS freezes (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                deployment_id TEXT NOT NULL,
                from_day INTEGER NOT NULL,
                until_day INTEGER NOT NULL,
                day INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS idempotency_keys (
                caller TEXT NOT NULL,
                key TEXT NOT NULL,
                path TEXT NOT NULL,
                body_hash TEXT NOT NULL,
                response_status INTEGER NOT NULL,
                response_body_json TEXT NOT NULL,
                PRIMARY KEY (caller, key)
            );
            CREATE TABLE IF NOT EXISTS temporal_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                day INTEGER NOT NULL,
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            """
        )
        release_columns = {
            row[1] for row in self._conn.execute("PRAGMA table_info(releases)")
        }
        if "requires_json" not in release_columns:
            self._conn.execute(
                "ALTER TABLE releases ADD COLUMN requires_json TEXT NOT NULL DEFAULT '[]'"
            )
        advisory_columns = {
            row[1] for row in self._conn.execute("PRAGMA table_info(advisories)")
        }
        for column in ("amended_day", "withdrawn_day"):
            if column not in advisory_columns:
                self._conn.execute(f"ALTER TABLE advisories ADD COLUMN {column} INTEGER")

    def _load_from_db(self) -> ServiceState:
        state = ServiceState()
        cur = self._conn.cursor()

        meta = {row[0]: row[1] for row in cur.execute("SELECT key, value FROM meta")}
        state.highest_day = int(meta.get("highest_day", "0"))
        state.known_floor = int(meta.get("known_floor", "0"))
        state.scan_floor = int(meta.get("scan_floor", "0"))
        state.feed_token = meta.get("feed_token", "")
        state.scanner_token = meta.get("scanner_token", "")
        state.ops_token = meta.get("ops_token", "")

        for (tok,) in cur.execute("SELECT token FROM used_tokens"):
            state.used_tokens.add(tok)

        for tid, tok in cur.execute("SELECT team_id, token FROM teams"):
            state.teams[tid] = Team(team_id=tid, token=tok)

        for did, tid, crit, wins_json, pkgs_json, lsd in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day FROM deployments"
        ):
            state.deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=json.loads(wins_json),
                packages=json.loads(pkgs_json),
                last_scan_day=lsd,
            )

        for ecosystem, pkg, ver, day, requires_json in cur.execute(
            "SELECT ecosystem, package, version, day, requires_json FROM releases"
        ):
            state.releases[(ecosystem, pkg, ver)] = Release(
                package=pkg,
                version=ver,
                day=day,
                ecosystem=ecosystem,
                requires=json.loads(requires_json),
            )

        for aid, ecosystem, pkg, r_json, sev, lik, pday, eday, amended_day, withdrawn_day in cur.execute(
            "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day, amended_day, withdrawn_day FROM advisories"
        ):
            state.advisories[aid] = Advisory(
                advisory_id=aid,
                package=pkg,
                ranges=json.loads(r_json),
                severity=sev,
                likelihood=lik,
                published_day=pday,
                exploited_day=eday,
                ecosystem=ecosystem,
                amended_day=amended_day,
                withdrawn_day=withdrawn_day,
            )

        for did, aid, ecosystem, pkg, ver, oday, fby in cur.execute(
            "SELECT deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by FROM open_exposures"
        ):
            state.open_exposures[(did, aid)] = OpenExposure(
                deployment_id=did,
                advisory_id=aid,
                package=pkg,
                version=ver,
                opened_day=oday,
                fix_by=fby,
                ecosystem=ecosystem,
            )

        for did, day, pkgs_json in cur.execute(
            "SELECT deployment_id, day, packages_json FROM scans ORDER BY seq ASC"
        ):
            state.scans.append(Scan(deployment_id=did, day=day, packages=json.loads(pkgs_json)))

        for did, day, crit, wins_json in cur.execute(
            "SELECT deployment_id, day, criticality, windows_json FROM changes ORDER BY seq ASC"
        ):
            state.changes.append(
                Change(
                    deployment_id=did,
                    day=day,
                    criticality=crit,
                    windows=json.loads(wins_json) if wins_json is not None else None,
                )
            )

        for day, slots, upg_json in cur.execute("SELECT day, slots, upgrades_json FROM plans"):
            state.plans[day] = Plan(day=day, slots=slots, upgrades=json.loads(upg_json))

        for ecosystem, package, version, day in cur.execute(
            "SELECT ecosystem, package, version, day FROM yanked_releases"
        ):
            key = (ecosystem, package, version)
            state.yanked_releases[key] = Yank(
                ecosystem=ecosystem, package=package, version=version, day=day
            )

        for deployment_id, from_day, until, day in cur.execute(
            "SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY seq ASC"
        ):
            state.freezes.append(
                Freeze(deployment_id=deployment_id, from_day=from_day, until=until, day=day)
            )

        for caller, key, path, bhash, status_code, rbody_json in cur.execute(
            "SELECT caller, key, path, body_hash, response_status, response_body_json FROM idempotency_keys"
        ):
            state.idempotency_keys[(caller, key)] = IdempotencyRecord(
                key=key,
                caller=caller,
                path=path,
                body_hash=bhash,
                response_status=status_code,
                response_body=json.loads(rbody_json),
            )

        for seq, day, kind, payload_json in cur.execute(
            "SELECT seq, day, kind, payload_json FROM temporal_events ORDER BY seq ASC"
        ):
            state.temporal_events.append(
                {"seq": seq, "day": day, "kind": kind, "payload": json.loads(payload_json)}
            )

        state.rebuild_indexes()

        history_json = meta.get("history_anchor")
        if history_json is None:
            state.capture_history_anchor(state.highest_day)
            self._conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('history_anchor', ?)",
                (json.dumps(state.history_to_dict()),),
            )
        else:
            history = json.loads(history_json)
            state.history_floor = history["floor"]
            state.history_deployments = {
                item["deployment_id"]: {
                    key: value for key, value in item.items() if key != "deployment_id"
                }
                for item in history["deployments"]
            }
            state.history_open_exposures = {
                (item["deployment_id"], item["advisory_id"]): OpenExposure(
                    deployment_id=item["deployment_id"],
                    advisory_id=item["advisory_id"],
                    ecosystem=item["ecosystem"],
                    package=item["package"],
                    version=item["version"],
                    opened_day=item["opened_day"],
                    fix_by=item["fix_by"],
                )
                for item in history["open_exposures"]
            }
            state.history_advisory_ids = set(history["advisory_ids"])
            state.history_scan_count = history["scan_count"]
            state.history_change_count = history["change_count"]

        # Cross-entity semantic consistency checks
        for dep in state.deployments.values():
            if dep.last_scan_day is None and dep.packages:
                raise ValueError("unscanned deployment cannot have packages")
            for p in dep.packages:
                rel = state.get_release(p["ecosystem"], p["package"], p["version"])
                if rel is None or (dep.last_scan_day is not None and rel.day > dep.last_scan_day):
                    raise ValueError("deployment runs unreleased package version")

        for adv in state.advisories.values():
            if adv.exploited_day is not None and adv.exploited_day < adv.published_day:
                raise ValueError("exploited_day precedes published_day")

        expected_exposures: dict[tuple[str, str], tuple[str, str, str]] = {}
        for dep in state.deployments.values():
            for p in dep.packages:
                for aid in state.advisories_by_package.get(
                    (p["ecosystem"], p["package"]), []
                ):
                    adv = state.advisories[aid]
                    if adv.withdrawn_day is None and version_in_any_range(
                        p["version"], adv.ranges, adv.ecosystem
                    ):
                        expected_exposures[(dep.deployment_id, aid)] = (
                            p["ecosystem"], p["package"], p["version"]
                        )

        if set(state.open_exposures.keys()) != set(expected_exposures.keys()):
            raise ValueError("open_exposures inconsistent with deployments and advisories")

        for (did, aid), exp in state.open_exposures.items():
            expected_ecosystem, expected_pkg, expected_ver = expected_exposures[(did, aid)]
            adv = state.advisories[aid]
            dep = state.deployments[did]
            if (
                exp.ecosystem != expected_ecosystem
                or adv.ecosystem != exp.ecosystem
                or exp.package != expected_pkg
                or exp.version != expected_ver
            ):
                raise ValueError("open_exposure package/version mismatch")
            if exp.fix_by != compute_fix_by(exp.opened_day, adv.severity):
                raise ValueError("open_exposure fix_by mismatch")
            if exp.opened_day < adv.published_day or dep.last_scan_day is None:
                raise ValueError("open_exposure opened_day inconsistent")

        for s in state.scans:
            if s.deployment_id not in state.deployments:
                raise ValueError("scan references unknown deployment")
            seen_scan_pkgs: set[tuple[str, str]] = set()
            for p in s.packages:
                package_key = (p["ecosystem"], p["package"])
                if package_key in seen_scan_pkgs:
                    raise ValueError("duplicate package in scan")
                seen_scan_pkgs.add(package_key)
                rel = state.get_release(p["ecosystem"], p["package"], p["version"])
                if rel is None or rel.day > s.day:
                    raise ValueError("scan references unreleased package version")

        for c in state.changes:
            if c.deployment_id not in state.deployments or (c.criticality is None and c.windows is None):
                raise ValueError("invalid change record")

        for key, yank in state.yanked_releases.items():
            release = state.get_release(yank.ecosystem, yank.package, yank.version)
            if (
                key != (yank.ecosystem, yank.package, yank.version)
                or release is None
                or release.version != yank.version
                or yank.day < 0
                or yank.day > state.highest_day
            ):
                raise ValueError("invalid yanked release")

        for freeze in state.freezes:
            if (
                freeze.deployment_id not in state.deployments
                or freeze.day < 0
                or freeze.day > state.highest_day
                or freeze.from_day < freeze.day
                or freeze.until < freeze.from_day
            ):
                raise ValueError("invalid freeze")

        for plan in state.plans.values():
            seen_upgs: set[tuple[str, str, str]] = set()
            slot_keys: set[tuple[str, ...]] = set()
            for u in plan.upgrades:
                if u["deployment_id"] not in state.deployments:
                    raise ValueError("plan references unknown deployment")
                package_key = (u["deployment_id"], u["ecosystem"], u["package"])
                if package_key in seen_upgs:
                    raise ValueError("duplicate deployment/package in plan")
                seen_upgs.add(package_key)
                rel = state.get_release(u["ecosystem"], u["package"], u["version"])
                if rel is None or rel.day > plan.day or rel.version != u["version"]:
                    raise ValueError("plan references unreleased package version")
                if u["ecosystem"] == "plain":
                    slot_keys.add(("plain", u["deployment_id"], u["package"]))
                else:
                    slot_keys.add((u["ecosystem"], u["package"], u["version"]))
            if len(slot_keys) > plan.slots:
                raise ValueError("plan exceeds slots")

        return state

    def _write_full_state_tx(self, state: ServiceState) -> None:
        """Replace all database contents inside an active transaction."""
        cur = self._conn.cursor()
        for tbl in (
            "meta",
            "used_tokens",
            "teams",
            "deployments",
            "releases",
            "advisories",
            "open_exposures",
            "scans",
            "changes",
            "plans",
            "yanked_releases",
            "freezes",
            "idempotency_keys",
            "temporal_events",
        ):
            cur.execute(f"DELETE FROM {tbl}")

        cur.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?)",
            [
                ("highest_day", str(state.highest_day)),
                ("known_floor", str(state.known_floor)),
                ("scan_floor", str(state.scan_floor)),
                ("feed_token", state.feed_token),
                ("scanner_token", state.scanner_token),
                ("ops_token", state.ops_token),
                ("history_anchor", json.dumps(state.history_to_dict())),
            ],
        )
        cur.executemany(
            "INSERT INTO used_tokens (token) VALUES (?)",
            [(t,) for t in state.used_tokens],
        )
        cur.executemany(
            "INSERT INTO teams (team_id, token) VALUES (?, ?)",
            [(t.team_id, t.token) for t in state.teams.values()],
        )
        cur.executemany(
            "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    d.deployment_id,
                    d.team_id,
                    d.criticality,
                    json.dumps(d.windows),
                    json.dumps(d.packages),
                    d.last_scan_day,
                )
                for d in state.deployments.values()
            ],
        )
        cur.executemany(
            "INSERT INTO releases (ecosystem, package, version, day, requires_json) VALUES (?, ?, ?, ?, ?)",
            [
                (r.ecosystem, r.package, r.version, r.day, json.dumps(r.requires))
                for r in state.releases.values()
            ],
        )
        cur.executemany(
            "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day, amended_day, withdrawn_day) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    a.advisory_id,
                    a.ecosystem,
                    a.package,
                    json.dumps(a.ranges),
                    a.severity,
                    a.likelihood,
                    a.published_day,
                    a.exploited_day,
                    a.amended_day,
                    a.withdrawn_day,
                )
                for a in state.advisories.values()
            ],
        )
        cur.executemany(
            "INSERT INTO open_exposures (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.version, e.opened_day, e.fix_by)
                for e in state.open_exposures.values()
            ],
        )
        cur.executemany(
            "INSERT INTO scans (deployment_id, day, packages_json) VALUES (?, ?, ?)",
            [(s.deployment_id, s.day, json.dumps(s.packages)) for s in state.scans],
        )
        cur.executemany(
            "INSERT INTO changes (deployment_id, day, criticality, windows_json) VALUES (?, ?, ?, ?)",
            [
                (
                    c.deployment_id,
                    c.day,
                    c.criticality,
                    json.dumps(c.windows) if c.windows is not None else None,
                )
                for c in state.changes
            ],
        )
        cur.executemany(
            "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
            [(p.day, p.slots, json.dumps(p.upgrades)) for p in state.plans.values()],
        )
        cur.executemany(
            "INSERT INTO yanked_releases (ecosystem, package, version, day) VALUES (?, ?, ?, ?)",
            [
                (y.ecosystem, y.package, y.version, y.day)
                for y in state.yanked_releases.values()
            ],
        )
        cur.executemany(
            "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
            [
                (f.deployment_id, f.from_day, f.until, f.day)
                for f in state.freezes
            ],
        )
        cur.executemany(
            "INSERT INTO idempotency_keys (caller, key, path, body_hash, response_status, response_body_json) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    r.caller,
                    r.key,
                    r.path,
                    r.body_hash,
                    r.response_status,
                    json.dumps(r.response_body),
                )
                for r in state.idempotency_keys.values()
            ],
        )
        cur.executemany(
            "INSERT INTO temporal_events (seq, day, kind, payload_json) VALUES (?, ?, ?, ?)",
            [
                (event["seq"], event["day"], event["kind"], json.dumps(event["payload"]))
                for event in state.temporal_events
            ],
        )

    def _begin(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")

    def _commit(self, *, invalidate_plan_cache: bool = True) -> None:
        self._conn.execute("COMMIT")
        self._query_cache = None
        if invalidate_plan_cache:
            self._plan_event_days = None
            self._plan_score_event_days = None
            self._plan_cache.clear()
            self._plan_rank_cache.clear()
            self._plan_candidate_index_cache.clear()
            self._plan_release_cache.clear()
            self._plan_release_start_cache.clear()
            self._plan_base_packages = None
            self._plan_package_signatures = None
            self._plan_only_plain = True

    def _rollback(self) -> None:
        try:
            self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    @staticmethod
    def _hash_body(body: dict[str, Any]) -> str:
        return hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def _save_idempotency_tx(
        self,
        caller: str,
        key: str,
        path: str,
        body_hash: str,
        status_code: int,
        response_body: dict[str, Any],
        request_day: Optional[int] = None,
    ) -> IdempotencyRecord:
        rec = IdempotencyRecord(
            key=key,
            caller=caller,
            path=path,
            body_hash=body_hash,
            response_status=status_code,
            response_body=response_body,
        )
        self._conn.execute(
            "INSERT OR REPLACE INTO idempotency_keys (caller, key, path, body_hash, response_status, response_body_json) VALUES (?, ?, ?, ?, ?, ?)",
            (caller, key, path, body_hash, status_code, json.dumps(response_body)),
        )
        if status_code < 400:
            request_day = request_day if request_day is not None else self._find_response_day(response_body)
            if request_day is not None:
                self._conn.execute(
                    "INSERT INTO temporal_events (day, kind, payload_json) VALUES (?, 'request', '{}')",
                    (request_day,),
                )
        return rec

    @staticmethod
    def _find_response_day(value: Any) -> Optional[int]:
        if isinstance(value, dict):
            for key in ("day", "published_day", "exploited_day", "from"):
                candidate = value.get(key)
                if _is_int(candidate):
                    return candidate
            for candidate in value.values():
                day = Storage._find_response_day(candidate)
                if day is not None:
                    return day
        elif isinstance(value, list):
            for candidate in value:
                day = Storage._find_response_day(candidate)
                if day is not None:
                    return day
        return None

    def _append_temporal_event_tx(
        self, day: int, kind: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        cursor = self._conn.execute(
            "INSERT INTO temporal_events (day, kind, payload_json) VALUES (?, ?, ?)",
            (day, kind, json.dumps(payload, sort_keys=True)),
        )
        return {"seq": cursor.lastrowid, "day": day, "kind": kind, "payload": deepcopy(payload)}

    def _temporal_events_locked(self) -> list[dict[str, Any]]:
        return [
            {"seq": seq, "day": day, "kind": kind, "payload": json.loads(payload_json)}
            for seq, day, kind, payload_json in self._conn.execute(
                "SELECT seq, day, kind, payload_json FROM temporal_events ORDER BY seq ASC"
            )
        ]

    def _invalidate_stage4_caches_locked(self) -> None:
        self._query_cache = None
        self._plan_event_days = None
        self._plan_score_event_days = None
        self._plan_cache.clear()
        self._plan_rank_cache.clear()
        self._plan_candidate_index_cache.clear()
        self._plan_release_cache.clear()
        self._plan_release_start_cache.clear()
        self._plan_base_packages = None
        self._plan_package_signatures = None

    def _set_highest_day_tx(self, day: int) -> int:
        new_highest = max(self._state.highest_day, day)
        if new_highest != self._state.highest_day:
            self._conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                (str(new_highest),),
            )
        return new_highest

    # --- Read helpers ---

    def get_caller(self, token: str) -> Optional[str]:
        with self._lock:
            return self._state.token_to_caller.get(token)

    def get_highest_day(self) -> int:
        with self._lock:
            return self._state.highest_day

    def get_advisory(self, advisory_id: str) -> Optional[Advisory]:
        with self._lock:
            return self._state.advisories.get(advisory_id)

    def get_deployment(self, deployment_id: str) -> Optional[Deployment]:
        with self._lock:
            return self._state.deployments.get(deployment_id)

    def validate_as_of(self, day: int) -> None:
        with self._lock:
            if (
                not _is_int(day)
                or day < self._state.history_floor
                or day > self._state.highest_day
            ):
                raise ValueError("as_of is outside the available history")

    def validate_known(self, known: int, as_of: int) -> None:
        with self._lock:
            if (
                not _is_int(known)
                or known < self._state.known_floor
                or known > self._state.highest_day
                or known < as_of
            ):
                raise ValueError("known is outside the available history")

    def get_deployment_as_of(self, deployment_id: str, day: int) -> Optional[dict[str, Any]]:
        with self._lock:
            deployment = self._state.deployments.get(deployment_id)
            if deployment is None:
                return None
            deployments, _ = self._history_at_day_locked(day)
            snapshot = deployments[deployment_id]
            return {
                "deployment_id": deployment.deployment_id,
                "team_id": deployment.team_id,
                "criticality": snapshot["criticality"],
                "windows": list(snapshot["windows"]),
                "packages": [dict(package) for package in snapshot["packages"]],
                "last_scan_day": snapshot["last_scan_day"],
            }

    def _check_idempotency_locked(
        self, caller: str, key: str, path: str, body_hash: str
    ) -> Optional[tuple[int, dict[str, Any]]]:
        rec = self._state.idempotency_keys.get((caller, key))
        if rec is None:
            return None
        if rec.path != path or rec.body_hash != body_hash:
            raise ValueError("idempotency_key_reuse")
        return (rec.response_status, rec.response_body)

    def _record_refusal_locked(
        self,
        caller: str,
        key: str,
        path: str,
        body_hash: str,
        status_code: int,
        code: str,
        message: str,
    ) -> tuple[int, dict[str, Any]]:
        body = {"error": {"code": code, "message": message}}
        self._begin()
        try:
            rec = self._save_idempotency_tx(caller, key, path, body_hash, status_code, body)
            self._commit()
        except Exception:
            self._rollback()
            raise
        self._state.idempotency_keys[(caller, key)] = rec
        return (status_code, body)

    # --- Atomic Operations (idempotency + stale_time + state + persistence) ---

    def op_rotate_token(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        day: int,
        new_token: str,
        team_id: Optional[str],
        role: Optional[str],
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )

            if team_id is not None and team_id not in self._state.teams:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 404, "not_found", "team not found"
                )

            if new_token in self._state.used_tokens:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "token_taken", "token already held or previously held"
                )

            if team_id is not None:
                resp_body = {"token": {"team_id": team_id, "day": day}}
            else:
                resp_body = {"token": {"role": role, "day": day}}

            self._begin()
            try:
                if team_id is not None:
                    old_token = self._state.teams[team_id].token
                    self._conn.execute(
                        "UPDATE teams SET token = ? WHERE team_id = ?",
                        (new_token, team_id),
                    )
                elif role == "feed":
                    old_token = self._state.feed_token
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('feed_token', ?)",
                        (new_token,),
                    )
                else:
                    old_token = self._state.scanner_token
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('scanner_token', ?)",
                        (new_token,),
                    )
                self._conn.execute(
                    "INSERT OR IGNORE INTO used_tokens (token) VALUES (?)",
                    (new_token,),
                )
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(caller, key, path, body_hash, 200, resp_body)
                self._commit()
            except Exception:
                self._rollback()
                raise

            if old_token:
                self._state.token_to_caller.pop(old_token, None)
            if team_id is not None:
                self._state.teams[team_id].token = new_token
                self._state.token_to_caller[new_token] = team_principal(team_id)
            elif role == "feed":
                self._state.feed_token = new_token
                self._state.token_to_caller[new_token] = role_principal("feed")
            else:
                self._state.scanner_token = new_token
                self._state.token_to_caller[new_token] = role_principal("scanner")
            self._state.used_tokens.add(new_token)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            return (200, resp_body)

    def op_create_release(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        package: str,
        version: str,
        day: int,
        ecosystem: str = "plain",
        requires: Optional[list[dict[str, Any]]] = None,
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )

            if self._state.get_release(ecosystem, package, version) is not None:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "already_released", "package and version already released"
                )

            resp_body = {
                "release": {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                    "day": day,
                    "requires": requires or [],
                }
            }
            release = Release(
                package=package,
                version=version,
                day=day,
                ecosystem=ecosystem,
                requires=deepcopy(requires or []),
            )

            self._begin()
            try:
                self._conn.execute(
                    "INSERT INTO releases (ecosystem, package, version, day, requires_json) VALUES (?, ?, ?, ?, ?)",
                    (ecosystem, package, version, day, json.dumps(release.requires)),
                )
                temporal_event = self._append_temporal_event_tx(
                    day,
                    "release",
                    {
                        "ecosystem": ecosystem,
                        "package": package,
                        "version": version,
                        "day": day,
                        "requires": deepcopy(release.requires),
                    },
                )
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(caller, key, path, body_hash, 201, resp_body)
                self._commit()
            except Exception:
                self._rollback()
                raise

            self._state.releases[(ecosystem, package, version)] = release
            pkg_list = self._state.releases_by_package.setdefault((ecosystem, package), [])
            pkg_list.append(version)
            pkg_list.sort(key=cmp_to_key(lambda a, b: version_compare(a, b, ecosystem)))
            self._state.temporal_events.append(temporal_event)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            self._invalidate_stage4_caches_locked()
            return (201, resp_body)

    def op_create_yank(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        ecosystem: str,
        package: str,
        version: str,
        day: int,
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )

            release = self._state.get_release(ecosystem, package, version)
            if release is None:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "unknown_release", "package and version not released"
                )

            yank_key = (ecosystem, package, release.version)
            if yank_key in self._state.yanked_releases:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "already_yanked", "release already yanked"
                )

            yank = Yank(ecosystem=ecosystem, package=package, version=release.version, day=day)
            resp_body = {
                "yank": {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": release.version,
                    "day": day,
                }
            }
            self._begin()
            try:
                self._conn.execute(
                    "INSERT INTO yanked_releases (ecosystem, package, version, day) VALUES (?, ?, ?, ?)",
                    (ecosystem, package, release.version, day),
                )
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(caller, key, path, body_hash, 200, resp_body)
                self._commit()
            except Exception:
                self._rollback()
                raise

            self._state.yanked_releases[yank_key] = yank
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            return (200, resp_body)

    def op_create_freeze(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        deployment_id: str,
        from_day: int,
        until: int,
        day: int,
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )

            deployment = self._state.deployments.get(deployment_id)
            if deployment is None or (
                not is_role_principal(caller, "ops")
                and deployment.team_id != principal_team_id(caller)
            ):
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 404, "not_found", "deployment not found"
                )

            freeze = Freeze(
                deployment_id=deployment_id, from_day=from_day, until=until, day=day
            )
            resp_body = {
                "freeze": {
                    "deployment_id": deployment_id,
                    "from": from_day,
                    "until": until,
                    "day": day,
                }
            }
            self._begin()
            try:
                self._conn.execute(
                    "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                    (deployment_id, from_day, until, day),
                )
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(caller, key, path, body_hash, 201, resp_body)
                self._commit()
            except Exception:
                self._rollback()
                raise

            self._state.freezes.append(freeze)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            return (201, resp_body)

    def op_create_advisory(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        advisory_id: str,
        package: str,
        ranges: list[dict[str, Optional[str]]],
        severity: int,
        likelihood: int,
        day: int,
        ecosystem: str = "plain",
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )

            if advisory_id in self._state.advisories:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "already_exists", "advisory_id already exists"
                )

            advisory = Advisory(
                advisory_id=advisory_id,
                ecosystem=ecosystem,
                package=package,
                ranges=ranges,
                severity=severity,
                likelihood=likelihood,
                published_day=day,
                exploited_day=None,
            )
            new_exposures: list[OpenExposure] = []
            fix_by = compute_fix_by(day, severity)
            for dep in self._state.deployments.values():
                for pkg_info in dep.packages:
                    if (
                        pkg_info["ecosystem"] == ecosystem
                        and pkg_info["package"] == package
                        and version_in_any_range(pkg_info["version"], ranges, ecosystem)
                    ):
                        new_exposures.append(
                            OpenExposure(
                                deployment_id=dep.deployment_id,
                                advisory_id=advisory_id,
                                package=package,
                                version=pkg_info["version"],
                                opened_day=day,
                                fix_by=fix_by,
                                ecosystem=ecosystem,
                            )
                        )
                        break

            resp_body = {
                "advisory": {
                    "advisory_id": advisory.advisory_id,
                    "ecosystem": advisory.ecosystem,
                    "package": advisory.package,
                    "ranges": advisory.ranges,
                    "severity": advisory.severity,
                    "likelihood": advisory.likelihood,
                    "published_day": advisory.published_day,
                    "exploited_day": None,
                    "amended_day": None,
                    "withdrawn_day": None,
                }
            }

            self._begin()
            try:
                self._conn.execute(
                    "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                    (advisory_id, ecosystem, package, json.dumps(ranges), severity, likelihood, day),
                )
                temporal_event = self._append_temporal_event_tx(
                    day,
                    "advisory",
                    {
                        "advisory_id": advisory_id,
                        "ecosystem": ecosystem,
                        "package": package,
                        "ranges": ranges,
                        "severity": severity,
                        "likelihood": likelihood,
                        "published_day": day,
                    },
                )
                if new_exposures:
                    self._conn.executemany(
                        "INSERT INTO open_exposures (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        [
                            (e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.version, e.opened_day, e.fix_by)
                            for e in new_exposures
                        ],
                    )
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(caller, key, path, body_hash, 201, resp_body)
                self._commit()
            except Exception:
                self._rollback()
                raise

            self._state.advisories[advisory_id] = advisory
            self._state.temporal_events.append(temporal_event)
            self._state.advisories_by_package.setdefault((ecosystem, package), []).append(advisory_id)
            for e in new_exposures:
                self._state.open_exposures[(e.deployment_id, e.advisory_id)] = e
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            self._invalidate_stage4_caches_locked()
            return (201, resp_body)

    def op_mark_exploited(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        advisory_id: str,
        day: int,
        since: Optional[int] = None,
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )

            advisory = self._state.advisories[advisory_id]
            if advisory.withdrawn_day is not None:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "withdrawn", "withdrawn advisory cannot be flagged"
                )
            exploited_day = day if since is None else since
            if exploited_day < advisory.published_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "before_publication", "since precedes advisory publication"
                )
            if advisory.exploited_day is not None:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "already_exploited", "advisory already exploited"
                )

            resp_body = {
                "advisory": {
                    "advisory_id": advisory.advisory_id,
                    "ecosystem": advisory.ecosystem,
                    "package": advisory.package,
                    "ranges": advisory.ranges,
                    "severity": advisory.severity,
                    "likelihood": advisory.likelihood,
                    "published_day": advisory.published_day,
                    "exploited_day": exploited_day,
                    "amended_day": advisory.amended_day,
                    "withdrawn_day": advisory.withdrawn_day,
                }
            }

            self._begin()
            try:
                self._conn.execute(
                    "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                    (exploited_day, advisory_id),
                )
                temporal_event = self._append_temporal_event_tx(
                    exploited_day,
                    "exploited",
                    {"advisory_id": advisory_id, "since": exploited_day, "accepted_day": day},
                )
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(
                    caller, key, path, body_hash, 200, resp_body, request_day=day
                )
                self._commit()
            except Exception:
                self._rollback()
                raise

            advisory.exploited_day = exploited_day
            self._state.temporal_events.append(temporal_event)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            self._invalidate_stage4_caches_locked()
            return (200, resp_body)

    def _replace_open_exposures_tx(
        self, exposures: dict[tuple[str, str], OpenExposure]
    ) -> None:
        self._conn.execute("DELETE FROM open_exposures")
        self._conn.executemany(
            "INSERT INTO open_exposures (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.version, e.opened_day, e.fix_by)
                for e in exposures.values()
            ],
        )

    def op_amend_advisory(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        advisory_id: str,
        day: int,
        ranges: Optional[list[dict[str, Optional[str]]]],
        severity: Optional[int],
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat
            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )
            advisory = self._state.advisories.get(advisory_id)
            if advisory is None:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 404, "not_found", "advisory not found"
                )
            if advisory.withdrawn_day is not None:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "withdrawn", "withdrawn advisory cannot be amended"
                )
            updated_ranges = deepcopy(advisory.ranges if ranges is None else ranges)
            for item in updated_ranges:
                introduced = item.get("introduced")
                fixed = item.get("fixed")
                if introduced is not None:
                    validate_version(introduced, advisory.ecosystem)
                if fixed is not None:
                    validate_version(fixed, advisory.ecosystem)
                if introduced is not None and fixed is not None and version_compare(
                    introduced, fixed, advisory.ecosystem
                ) >= 0:
                    return self._record_refusal_locked(
                        caller, key, path, body_hash, 422, "invalid_ranges", "invalid advisory ranges"
                    )
            updated_severity = advisory.severity if severity is None else severity
            resp_body = {
                "advisory": {
                    "advisory_id": advisory.advisory_id,
                    "ecosystem": advisory.ecosystem,
                    "package": advisory.package,
                    "ranges": updated_ranges,
                    "severity": updated_severity,
                    "likelihood": advisory.likelihood,
                    "published_day": advisory.published_day,
                    "exploited_day": advisory.exploited_day,
                    "amended_day": day,
                    "withdrawn_day": advisory.withdrawn_day,
                }
            }
            event_payload: dict[str, Any] = {"advisory_id": advisory_id}
            if ranges is not None:
                event_payload["ranges"] = updated_ranges
            if severity is not None:
                event_payload["severity"] = severity
            self._begin()
            try:
                self._conn.execute(
                    "UPDATE advisories SET ranges_json = ?, severity = ?, amended_day = ? WHERE advisory_id = ?",
                    (json.dumps(updated_ranges), updated_severity, day, advisory_id),
                )
                temporal_event = self._append_temporal_event_tx(day, "amendment", event_payload)
                new_highest = self._set_highest_day_tx(day)
                _, _, exposures, _, _ = self._stage4_history_at_day_locked(new_highest)
                self._replace_open_exposures_tx(exposures)
                rec = self._save_idempotency_tx(
                    caller, key, path, body_hash, 200, resp_body, request_day=day
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
            advisory.ranges = updated_ranges
            advisory.severity = updated_severity
            advisory.amended_day = day
            self._state.open_exposures = exposures
            self._state.temporal_events.append(temporal_event)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            self._invalidate_stage4_caches_locked()
            return 200, resp_body

    def op_withdraw_advisory(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        advisory_id: str,
        day: int,
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat
            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )
            advisory = self._state.advisories.get(advisory_id)
            if advisory is None:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 404, "not_found", "advisory not found"
                )
            if advisory.withdrawn_day is not None:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "withdrawn", "advisory already withdrawn"
                )
            resp_body = {
                "advisory": {
                    "advisory_id": advisory.advisory_id,
                    "ecosystem": advisory.ecosystem,
                    "package": advisory.package,
                    "ranges": advisory.ranges,
                    "severity": advisory.severity,
                    "likelihood": advisory.likelihood,
                    "published_day": advisory.published_day,
                    "exploited_day": advisory.exploited_day,
                    "amended_day": advisory.amended_day,
                    "withdrawn_day": day,
                }
            }
            self._begin()
            try:
                self._conn.execute(
                    "UPDATE advisories SET withdrawn_day = ? WHERE advisory_id = ?",
                    (day, advisory_id),
                )
                temporal_event = self._append_temporal_event_tx(
                    day, "withdrawal", {"advisory_id": advisory_id}
                )
                new_highest = self._set_highest_day_tx(day)
                _, _, exposures, _, _ = self._stage4_history_at_day_locked(new_highest)
                self._replace_open_exposures_tx(exposures)
                rec = self._save_idempotency_tx(
                    caller, key, path, body_hash, 200, resp_body, request_day=day
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
            advisory.withdrawn_day = day
            self._state.open_exposures = exposures
            self._state.temporal_events.append(temporal_event)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            self._invalidate_stage4_caches_locked()
            return 200, resp_body

    def op_accept_risk(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        deployment_id: str,
        advisory_id: str,
        day: int,
        until: int,
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat
            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )
            deployment = self._state.deployments.get(deployment_id)
            advisory = self._state.advisories.get(advisory_id)
            if deployment is None or (
                not is_role_principal(caller, "ops")
                and deployment.team_id != principal_team_id(caller)
            ):
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 404, "not_found", "exposure not found"
                )
            _, _, exposures, _, _ = self._stage4_history_at_day_locked(day)
            if (deployment_id, advisory_id) not in exposures:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "not_exposed", "exposure is not open"
                )
            acceptance = {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "from": day,
                "until": until,
            }
            resp_body = {"acceptance": acceptance}
            self._begin()
            try:
                temporal_event = self._append_temporal_event_tx(day, "acceptance", acceptance)
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(
                    caller, key, path, body_hash, 201, resp_body, request_day=day
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
            self._state.temporal_events.append(temporal_event)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            self._invalidate_stage4_caches_locked()
            return 201, resp_body

    def op_report_scan(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        deployment_id: str,
        day: int,
        packages: list[dict[str, str]],
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < max(
                self._state.history_floor,
                self._state.scan_floor,
                self._state.highest_day - 14,
            ):
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "scan is more than 14 days behind"
                )

            for pkg in packages:
                release = self._state.get_release(
                    pkg["ecosystem"], pkg["package"], pkg["version"]
                )
                if release is None or release.day > day:
                    return self._record_refusal_locked(
                        caller, key, path, body_hash, 409, "unknown_release", "package and version not released"
                    )

            deployment = self._state.deployments[deployment_id]
            sorted_packages = sorted(
                [dict(p) for p in packages], key=lambda x: (x["ecosystem"], x["package"])
            )

            to_delete: list[tuple[str, str]] = []
            to_upsert: list[OpenExposure] = []

            scan_rec = Scan(deployment_id=deployment_id, day=day, packages=sorted_packages)

            self._begin()
            try:
                self._conn.execute(
                    "UPDATE deployments SET packages_json = ?, last_scan_day = ? WHERE deployment_id = ?",
                    (json.dumps(sorted_packages), day, deployment_id),
                )
                self._conn.execute(
                    "INSERT INTO scans (deployment_id, day, packages_json) VALUES (?, ?, ?)",
                    (deployment_id, day, json.dumps(sorted_packages)),
                )
                temporal_event = self._append_temporal_event_tx(
                    day,
                    "scan",
                    {
                        "deployment_id": deployment_id,
                        "day": day,
                        "packages": sorted_packages,
                    },
                )
                new_highest = self._set_highest_day_tx(day)
                snapshots, _, exposures, _, _ = self._stage4_history_at_day_locked(new_highest)
                current = snapshots[deployment_id]
                self._conn.execute(
                    "UPDATE deployments SET packages_json = ?, last_scan_day = ? WHERE deployment_id = ?",
                    (json.dumps(current["packages"]), current["last_scan_day"], deployment_id),
                )
                self._conn.execute("DELETE FROM open_exposures")
                self._conn.executemany(
                    "INSERT INTO open_exposures (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.version, e.opened_day, e.fix_by)
                        for e in exposures.values()
                    ],
                )
                resp_body = {
                    "deployment": {
                        "deployment_id": deployment.deployment_id,
                        "team_id": deployment.team_id,
                        "criticality": deployment.criticality,
                        "windows": list(deployment.windows),
                        "packages": current["packages"],
                        "last_scan_day": current["last_scan_day"],
                    }
                }
                rec = self._save_idempotency_tx(
                    caller, key, path, body_hash, 200, resp_body, request_day=day
                )
                self._commit()
            except Exception:
                self._rollback()
                raise

            deployment.packages = current["packages"]
            deployment.last_scan_day = current["last_scan_day"]
            self._state.scans.append(scan_rec)
            self._state.open_exposures = exposures
            self._state.temporal_events.append(temporal_event)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            self._invalidate_stage4_caches_locked()
            return (200, resp_body)

    def op_change_deployment(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        deployment_id: str,
        day: int,
        criticality: Optional[int],
        windows: Optional[list[int]],
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )

            deployment = self._state.deployments[deployment_id]
            new_crit = criticality if criticality is not None else deployment.criticality
            new_wins = sorted(windows) if windows is not None else list(deployment.windows)

            resp_body = {
                "deployment": {
                    "deployment_id": deployment.deployment_id,
                    "team_id": deployment.team_id,
                    "criticality": new_crit,
                    "windows": new_wins,
                    "packages": [dict(p) for p in deployment.packages],
                    "last_scan_day": deployment.last_scan_day,
                }
            }
            change_rec = Change(
                deployment_id=deployment_id,
                day=day,
                criticality=criticality,
                windows=sorted(windows) if windows is not None else None,
            )

            self._begin()
            try:
                self._conn.execute(
                    "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                    (new_crit, json.dumps(new_wins), deployment_id),
                )
                self._conn.execute(
                    "INSERT INTO changes (deployment_id, day, criticality, windows_json) VALUES (?, ?, ?, ?)",
                    (
                        deployment_id,
                        day,
                        criticality,
                        json.dumps(change_rec.windows) if change_rec.windows is not None else None,
                    ),
                )
                temporal_event = self._append_temporal_event_tx(
                    day,
                    "change",
                    {
                        "deployment_id": deployment_id,
                        "day": day,
                        "criticality": criticality,
                        "windows": change_rec.windows,
                    },
                )
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(
                    caller, key, path, body_hash, 200, resp_body, request_day=day
                )
                self._commit()
            except Exception:
                self._rollback()
                raise

            deployment.criticality = new_crit
            deployment.windows = new_wins
            self._state.changes.append(change_rec)
            self._state.temporal_events.append(temporal_event)
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            self._invalidate_stage4_caches_locked()
            return (200, resp_body)

    def _generate_plan_stage1(self, day: int, slots: int) -> list[dict[str, str]]:
        if slots == 0 or not self._state.open_exposures:
            return []

        # Group open exposures on in-window deployments by (deployment_id, package).
        # Store base_weight (without criticality) so identical (pkg, curr_ver, adv_base_weights)
        # groups can share the closing-version calculation across deployments.
        exps_by_dep_pkg: dict[tuple[str, str], list[tuple[Advisory, int]]] = {}
        curr_ver_by_dep_pkg: dict[tuple[str, str], str] = {}
        day_mod = day % 7
        for exp in self._state.open_exposures.values():
            dep = self._state.deployments[exp.deployment_id]
            if day_mod not in dep.windows:
                continue
            adv = self._state.advisories[exp.advisory_id]
            exploited = adv.exploited_day is not None and adv.exploited_day <= day
            overdue = day > exp.fix_by
            base_weight = adv.severity * (10 if exploited else 1) * (5 if overdue else 1)
            dp_key = (exp.deployment_id, exp.package)
            exps_by_dep_pkg.setdefault(dp_key, []).append((adv, base_weight))
            curr_ver_by_dep_pkg[dp_key] = exp.version

        if not exps_by_dep_pkg:
            return []

        # Precompute sorted version tuples per referenced package
        pkg_v_tuples: dict[str, list[tuple[int, int, int]]] = {}
        pkg_v_strs: dict[str, list[str]] = {}
        for _, pkg in exps_by_dep_pkg.keys():
            if pkg not in pkg_v_tuples:
                entries = self._state.releases_by_package.get(pkg, [])
                pkg_v_tuples[pkg] = [vt for vt, _ in entries]
                pkg_v_strs[pkg] = [vs for _, vs in entries]

        # Precompute closed-version index intervals [a, b) per referenced advisory via bisect
        adv_closed_intervals: dict[str, list[tuple[int, int]]] = {}
        for (_, pkg), items in exps_by_dep_pkg.items():
            v_tuples = pkg_v_tuples[pkg]
            r_len = len(v_tuples)
            if r_len == 0:
                continue
            for adv, _ in items:
                if adv.advisory_id in adv_closed_intervals:
                    continue
                covered: list[tuple[int, int]] = []
                for rng in adv.ranges:
                    intro = rng["introduced"]
                    fixed = rng["fixed"]
                    lo = bisect_left(v_tuples, parse_version(intro)) if intro is not None else 0
                    hi = bisect_left(v_tuples, parse_version(fixed)) if fixed is not None else r_len
                    if lo < hi:
                        covered.append((lo, hi))
                covered.sort()
                merged: list[tuple[int, int]] = []
                for lo, hi in covered:
                    if merged and lo <= merged[-1][1]:
                        if hi > merged[-1][1]:
                            merged[-1] = (merged[-1][0], hi)
                    else:
                        merged.append((lo, hi))
                intervals: list[tuple[int, int]] = []
                pos = 0
                for lo, hi in merged:
                    if pos < lo:
                        intervals.append((pos, lo))
                    pos = hi
                if pos < r_len:
                    intervals.append((pos, r_len))
                adv_closed_intervals[adv.advisory_id] = intervals

        # Memoize best closing upgrade per (pkg, first_newer_idx, sorted (advisory_id, base_weight)...)
        memo: dict[tuple[Any, ...], Optional[tuple[int, int, str]]] = {}
        candidates: list[tuple[int, int, str, str, str]] = []

        for (dep_id, pkg), items in exps_by_dep_pkg.items():
            v_tuples = pkg_v_tuples[pkg]
            r_len = len(v_tuples)
            if r_len == 0:
                continue
            first_newer_idx = bisect_right(v_tuples, parse_version(curr_ver_by_dep_pkg[(dep_id, pkg)]))
            if first_newer_idx >= r_len:
                continue

            items_sorted = sorted(items, key=lambda x: x[0].advisory_id)
            memo_key = (pkg, first_newer_idx, tuple((adv.advisory_id, bw) for adv, bw in items_sorted))
            cached = memo.get(memo_key)
            if cached is None and memo_key not in memo:
                diff_w = [0] * (r_len + 1)
                diff_c = [0] * (r_len + 1)
                for adv, bw in items_sorted:
                    for a, b in adv_closed_intervals[adv.advisory_id]:
                        if b <= first_newer_idx:
                            continue
                        start = a if a > first_newer_idx else first_newer_idx
                        diff_w[start] += bw
                        diff_w[b] -= bw
                        diff_c[start] += 1
                        diff_c[b] -= 1

                running_w = 0
                running_c = 0
                best_bw = -1
                best_cnt = 0
                best_idx = -1
                for idx in range(first_newer_idx, r_len):
                    running_w += diff_w[idx]
                    running_c += diff_c[idx]
                    if running_c > 0 and (
                        running_w > best_bw or (running_w == best_bw and running_c > best_cnt)
                    ):
                        best_bw = running_w
                        best_cnt = running_c
                        best_idx = idx
                if best_idx >= 0:
                    cached = (best_bw, best_cnt, pkg_v_strs[pkg][best_idx])
                memo[memo_key] = cached

            if cached is not None:
                best_bw, best_cnt, best_ver = cached
                crit = self._state.deployments[dep_id].criticality
                candidates.append((best_bw * crit, best_cnt, dep_id, pkg, best_ver))

        candidates.sort(key=lambda item: (-item[0], -item[1], item[2], item[3]))
        return [
            {"deployment_id": dep_id, "package": pkg, "version": ver}
            for _, _, dep_id, pkg, ver in candidates[:slots]
        ]

    def _plan_event_days_locked(self) -> tuple[int, ...]:
        if self._plan_event_days is None:
            event_days = {release.day for release in self._state.releases.values()}
            for event in self._state.temporal_events:
                if event["kind"] == "acceptance":
                    event_days.add(event["day"])
                    event_days.add(event["payload"]["until"] + 1)
            event_days.update(
                advisory.exploited_day
                for advisory in self._state.advisories.values()
                if advisory.exploited_day is not None
            )
            event_days.update(
                exposure.fix_by + 1 for exposure in self._state.open_exposures.values()
            )
            self._plan_event_days = tuple(sorted(event_days))
        return self._plan_event_days

    def _plan_score_event_days_locked(self) -> tuple[int, ...]:
        if self._plan_score_event_days is None:
            event_days = {
                advisory.exploited_day
                for advisory in self._state.advisories.values()
                if advisory.exploited_day is not None
            }
            self._plan_score_event_days = tuple(sorted(event_days))
        return self._plan_score_event_days

    def _plan_base_packages_locked(
        self,
    ) -> dict[tuple[str, str, str], _PlanPackageRanks]:
        if self._plan_base_packages is None:
            grouped: dict[
                tuple[str, str, str], list[tuple[int, OpenExposure, Optional[int], int]]
            ] = {}
            only_plain = True
            for exposure in self._state.open_exposures.values():
                deployment = self._state.deployments[exposure.deployment_id]
                advisory = self._state.advisories[exposure.advisory_id]
                package_key = (
                    exposure.deployment_id,
                    exposure.ecosystem,
                    exposure.package,
                )
                grouped.setdefault(package_key, []).append(
                    (
                        deployment.criticality * advisory.severity,
                        exposure,
                        advisory.exploited_day,
                        exposure.fix_by,
                    )
                )
                if exposure.ecosystem != "plain":
                    only_plain = False

            self._plan_base_packages = {
                package_key: tuple(
                    sorted(
                        entries,
                        key=lambda item: (-item[0], item[1].advisory_id),
                    )
                )
                for package_key, entries in grouped.items()
            }
            signature_intern: dict[_PlanPackageSignature, _PlanPackageSignature] = {}
            package_signatures: dict[
                tuple[str, str, str], _PlanPackageSignature
            ] = {}
            for package_key, entries in self._plan_base_packages.items():
                signature: _PlanPackageSignature = (
                    package_key[1],
                    package_key[2],
                    tuple(
                        (
                            base_weight,
                            exposure.advisory_id,
                            exposure.version,
                            exploited_day,
                            fix_by,
                        )
                        for base_weight, exposure, exploited_day, fix_by in entries
                    ),
                )
                package_signatures[package_key] = signature_intern.setdefault(
                    signature, signature
                )
            self._plan_package_signatures = package_signatures
            self._plan_only_plain = only_plain
        return self._plan_base_packages

    def _plan_package_candidate_index_locked(
        self,
        signature: _PlanPackageSignature,
        entries: _PlanPackageRanks,
    ) -> _PlanPackageCandidateIndex:
        ecosystem, package, _ = signature
        candidates: list[_PlanCandidate] = []
        exploited_bits: dict[int, int] = {}
        fix_by_bits: dict[int, int] = {}
        release_bits: dict[int, int] = {}
        uncached_release_catalogs: dict[
            tuple[str, str, str], _PlanReleaseCatalog
        ] = {}

        for entry_index, (_, exposure, exploited_day, fix_by) in enumerate(entries):
            release_cache_key = (ecosystem, package, exposure.advisory_id)
            release_catalog = self._plan_release_cache.get(release_cache_key)
            if release_catalog is None:
                release_catalog = uncached_release_catalogs.get(release_cache_key)
            if release_catalog is None:
                advisory = self._state.advisories[exposure.advisory_id]
                eligible_releases = []
                eligible_prefix_counts = [0]
                versions = self._state.releases_by_package.get(
                    (ecosystem, package), []
                )
                for version in versions:
                    is_eligible = (
                        (ecosystem, package, version)
                        not in self._state.yanked_releases
                        and not version_in_any_range(
                            version, advisory.ranges, ecosystem
                        )
                    )
                    if is_eligible:
                        release = self._state.releases[(ecosystem, package, version)]
                        eligible_releases.append((version, release.day))
                    eligible_prefix_counts.append(
                        eligible_prefix_counts[-1] + is_eligible
                    )

                eligible_releases_tuple = tuple(eligible_releases)
                suffix_min_days = [0] * len(eligible_releases_tuple)
                earliest_day = 2**63 - 1
                for release_index in range(len(eligible_releases_tuple) - 1, -1, -1):
                    earliest_day = min(
                        earliest_day,
                        eligible_releases_tuple[release_index][1],
                    )
                    suffix_min_days[release_index] = earliest_day
                release_catalog = (
                    eligible_releases_tuple,
                    tuple(suffix_min_days),
                    tuple(eligible_prefix_counts),
                )
                uncached_release_catalogs[release_cache_key] = release_catalog
                if len(self._plan_release_cache) < 65536:
                    self._plan_release_cache[release_cache_key] = release_catalog

            release_versions, suffix_min_days, eligible_prefix_counts = release_catalog
            release_start_key = (ecosystem, package, exposure.version)
            base_start = self._plan_release_start_cache.get(release_start_key)
            if base_start is None:
                base_versions = self._state.releases_by_package.get(
                    (ecosystem, package), []
                )
                lower = 0
                upper = len(base_versions)
                while lower < upper:
                    middle = (lower + upper) // 2
                    if (
                        version_compare(
                            base_versions[middle], exposure.version, ecosystem
                        )
                        <= 0
                    ):
                        lower = middle + 1
                    else:
                        upper = middle
                base_start = lower
                if len(self._plan_release_start_cache) < 65536:
                    self._plan_release_start_cache[release_start_key] = base_start

            candidate_start = eligible_prefix_counts[base_start]
            if candidate_start >= len(release_versions):
                continue

            bit = 1 << len(candidates)
            candidates.append((entry_index, candidate_start, release_catalog))
            if exploited_day is not None:
                exploited_bits[exploited_day] = (
                    exploited_bits.get(exploited_day, 0) | bit
                )
            fix_by_bits[fix_by] = fix_by_bits.get(fix_by, 0) | bit
            earliest_release_day = suffix_min_days[candidate_start]
            release_bits[earliest_release_day] = (
                release_bits.get(earliest_release_day, 0) | bit
            )

        def cumulative_masks(
            masks_by_day: dict[int, int],
        ) -> tuple[tuple[int, ...], tuple[int, ...]]:
            days = tuple(sorted(masks_by_day))
            masks = [0]
            current_mask = 0
            for event_day in days:
                current_mask |= masks_by_day[event_day]
                masks.append(current_mask)
            return days, tuple(masks)

        exploited_days, exploited_masks = cumulative_masks(exploited_bits)
        fix_by_days, overdue_masks = cumulative_masks(fix_by_bits)
        release_days, release_masks = cumulative_masks(release_bits)
        return _PlanPackageCandidateIndex(
            candidates=tuple(candidates),
            all_mask=(1 << len(candidates)) - 1,
            exploited_days=exploited_days,
            exploited_masks=exploited_masks,
            fix_by_days=fix_by_days,
            overdue_masks=overdue_masks,
            release_days=release_days,
            release_masks=release_masks,
        )

    @staticmethod
    def _plan_slot_key(upgrade: dict[str, str]) -> tuple[str, ...]:
        if upgrade["ecosystem"] == "plain":
            return ("plain", upgrade["deployment_id"], upgrade["package"])
        return (upgrade["ecosystem"], upgrade["package"], upgrade["version"])

    def _dependency_plan_candidates_locked(
        self, deployment_id: str, day: int
    ) -> dict[tuple[str, str], list[str]]:
        deployment = self._state.deployments[deployment_id]
        candidates: dict[tuple[str, str], list[str]] = {}
        for package in deployment.packages:
            ecosystem = package["ecosystem"]
            package_name = package["package"]
            current_version = package["version"]
            package_key = (ecosystem, package_name)
            versions = [
                release.version
                for release in self._state.releases.values()
                if release.ecosystem == ecosystem
                and release.package == package_name
                and release.day <= day
                and version_compare(release.version, current_version, ecosystem) > 0
                and (ecosystem, package_name, release.version)
                not in self._state.yanked_releases
            ]
            versions.sort(key=cmp_to_key(lambda left, right: version_compare(left, right, ecosystem)))
            candidates[package_key] = versions
        return candidates

    @staticmethod
    def _requirement_range_holds(
        version: Optional[str], version_range: dict[str, Optional[str]], ecosystem: str
    ) -> bool:
        if version is None:
            return False
        introduced = version_range["introduced"]
        fixed = version_range["fixed"]
        return (
            (introduced is None or version_compare(version, introduced, ecosystem) >= 0)
            and (fixed is None or version_compare(version, fixed, ecosystem) < 0)
        )

    def _plan_requirement_violation_locked(
        self,
        deployment_id: str,
        upgrades: dict[tuple[str, str], str],
    ) -> Optional[tuple[tuple[str, str], tuple[str, str]]]:
        deployment = self._state.deployments[deployment_id]
        current = {
            (package["ecosystem"], package["package"]): package["version"]
            for package in deployment.packages
        }
        final_versions = {**current, **upgrades}
        for owner in sorted(current):
            owner_version = final_versions[owner]
            release = self._state.get_release(owner[0], owner[1], owner_version)
            if release is None:
                return owner, owner
            for requirement in release.requires:
                target = (owner[0], requirement["package"])
                if owner not in upgrades and target not in upgrades:
                    continue
                if not self._requirement_range_holds(
                    final_versions.get(target), requirement["range"], owner[0]
                ):
                    return owner, target
        return None

    def _dependency_bundle_locked(
        self,
        deployment_id: str,
        target: tuple[str, str],
        target_version: str,
        day: int,
        slots: int,
        plan_upgrades: list[dict[str, str]],
        candidates: dict[tuple[str, str], list[str]],
    ) -> Optional[list[dict[str, str]]]:
        base = {
            (upgrade["ecosystem"], upgrade["package"]): upgrade["version"]
            for upgrade in plan_upgrades
            if upgrade["deployment_id"] == deployment_id
        }
        if target in base:
            return None
        fixed = set(base) | {target}
        assignments = {target: target_version}
        existing_slots = {self._plan_slot_key(upgrade) for upgrade in plan_upgrades}
        deployment = self._state.deployments[deployment_id]
        current_versions = {
            (package["ecosystem"], package["package"]): package["version"]
            for package in deployment.packages
        }
        fixed_versions = {**base, target: target_version}
        for owner_key, current_version in current_versions.items():
            if owner_key not in fixed and candidates.get(owner_key):
                continue
            owner_version = fixed_versions.get(owner_key, current_version)
            owner_release = self._state.get_release(owner_key[0], owner_key[1], owner_version)
            if owner_release is None:
                return None
            for requirement in owner_release.requires:
                dependency = (owner_key[0], requirement["package"])
                dependency_version = fixed_versions.get(dependency)
                if dependency_version is not None and not self._requirement_range_holds(
                    dependency_version, requirement["range"], owner_key[0]
                ):
                    return None

        incoming_ranges: dict[tuple[str, str], set[tuple[Optional[str], Optional[str]]]] = {
            package_key: set() for package_key in candidates
        }
        for owner_key, current_version in current_versions.items():
            possible_versions = set(candidates.get(owner_key, [])) | {current_version}
            if owner_key in base:
                possible_versions.add(base[owner_key])
            for owner_version in possible_versions:
                owner_release = self._state.get_release(owner_key[0], owner_key[1], owner_version)
                if owner_release is None:
                    continue
                for requirement in owner_release.requires:
                    dependency = (owner_key[0], requirement["package"])
                    if dependency in incoming_ranges:
                        version_range = requirement["range"]
                        incoming_ranges[dependency].add(
                            (version_range["introduced"], version_range["fixed"])
                        )

        candidate_options: dict[tuple[str, str], list[str]] = {}
        for package_key, versions in candidates.items():
            options: list[str] = []
            seen_effects: set[tuple[Any, ...]] = set()
            for version in versions:
                release = self._state.get_release(package_key[0], package_key[1], version)
                if release is None:
                    continue
                requirements_signature = tuple(
                    sorted(
                        [
                            (
                                requirement["package"],
                                requirement["range"]["introduced"],
                                requirement["range"]["fixed"],
                            )
                            for requirement in release.requires
                        ],
                        key=lambda item: (item[0], item[1] or "", item[2] or ""),
                    )
                )
                incoming_signature = tuple(
                    self._requirement_range_holds(
                        version,
                        {"introduced": introduced, "fixed": fixed},
                        package_key[0],
                    )
                    for introduced, fixed in sorted(
                        incoming_ranges[package_key],
                        key=lambda item: (item[0] or "", item[1] or ""),
                    )
                )
                upgrade = {
                    "deployment_id": deployment_id,
                    "ecosystem": package_key[0],
                    "package": package_key[1],
                    "version": version,
                }
                effect = (
                    requirements_signature,
                    incoming_signature,
                    self._plan_slot_key(upgrade) in existing_slots,
                )
                if effect not in seen_effects:
                    seen_effects.add(effect)
                    options.append(version)
            candidate_options[package_key] = options

        best: Optional[list[dict[str, str]]] = None
        best_signature: Optional[tuple[Any, ...]] = None
        visited: set[tuple[tuple[str, str, str], ...]] = set()

        def rank_signature(values: dict[tuple[str, str], str]) -> tuple[Any, ...]:
            deployment = self._state.deployments[deployment_id]
            package_order = sorted(
                (package["ecosystem"], package["package"])
                for package in deployment.packages
            )
            signature: list[tuple[str, str, int]] = []
            for package_key in package_order:
                if package_key not in values:
                    continue
                versions = candidates.get(package_key, [])
                try:
                    version_rank = versions.index(values[package_key])
                except ValueError:
                    version_rank = len(versions)
                signature.append((package_key[0], package_key[1], version_rank))
            return tuple(signature)

        def search(current_assignments: dict[tuple[str, str], str]) -> None:
            nonlocal best, best_signature
            signature = tuple(
                sorted((ecosystem, package, version) for (ecosystem, package), version in current_assignments.items())
            )
            if signature in visited:
                return
            visited.add(signature)
            if best is not None and len(current_assignments) > len(best):
                return

            additions = [
                {
                    "deployment_id": deployment_id,
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                }
                for (ecosystem, package), version in current_assignments.items()
            ]
            if len(existing_slots | {self._plan_slot_key(item) for item in additions}) > slots:
                return

            combined = {**base, **current_assignments}
            violation = self._plan_requirement_violation_locked(deployment_id, combined)
            if violation is None:
                score = (len(current_assignments), rank_signature(current_assignments))
                if best_signature is None or score < best_signature:
                    best = additions
                    best_signature = score
                return
            if best is not None and len(current_assignments) >= len(best):
                return

            owner, target_key = violation
            branch_keys = [owner, target_key]
            for package_key in branch_keys:
                if package_key in fixed:
                    continue
                for version in candidate_options.get(package_key, []):
                    if current_assignments.get(package_key) == version:
                        continue
                    next_assignments = dict(current_assignments)
                    next_assignments[package_key] = version
                    search(next_assignments)

        search(assignments)
        return best

    def _generate_dependency_plan_locked(self, day: int, slots: int) -> list[dict[str, str]]:
        if slots == 0 or not self._state.open_exposures:
            return []
        _, _, _, acceptances, _ = self._stage4_history_at_day_locked(day)
        accepted_keys = set(self._accepted_until_map(acceptances, day))
        frozen = {
            freeze.deployment_id
            for freeze in self._state.freezes
            if freeze.from_day <= day <= freeze.until
        }
        eligible_deployments = {
            deployment_id
            for deployment_id, deployment in self._state.deployments.items()
            if day % 7 in deployment.windows and deployment_id not in frozen
        }
        ranked_exposures = []
        for exposure in self._state.open_exposures.values():
            if (
                exposure.deployment_id not in eligible_deployments
                or (exposure.deployment_id, exposure.advisory_id) in accepted_keys
            ):
                continue
            deployment = self._state.deployments[exposure.deployment_id]
            advisory = self._state.advisories[exposure.advisory_id]
            exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
            overdue = day > exposure.fix_by
            weight = compute_weight(deployment.criticality, advisory.severity, exploited, overdue)
            ranked_exposures.append(
                (-weight, exposure.deployment_id, exposure.advisory_id, exposure)
            )
        ranked_exposures.sort(key=lambda item: (item[0], item[1], item[2]))
        if not ranked_exposures:
            return []

        candidate_cache = {
            deployment_id: self._dependency_plan_candidates_locked(deployment_id, day)
            for deployment_id in eligible_deployments
        }
        upgrades: list[dict[str, str]] = []

        while True:
            added = False
            for _, deployment_id, _, exposure in ranked_exposures:
                package_key = (exposure.ecosystem, exposure.package)
                planned = next(
                    (
                        item
                        for item in upgrades
                        if item["deployment_id"] == deployment_id
                        and (item["ecosystem"], item["package"]) == package_key
                    ),
                    None,
                )
                if planned is not None:
                    continue
                current = next(
                    package["version"]
                    for package in self._state.deployments[deployment_id].packages
                    if (package["ecosystem"], package["package"]) == package_key
                )
                advisory = self._state.advisories[exposure.advisory_id]
                for version in candidate_cache[deployment_id].get(package_key, []):
                    if version_compare(version, current, exposure.ecosystem) <= 0:
                        continue
                    if version_in_any_range(version, advisory.ranges, exposure.ecosystem):
                        continue
                    candidate = {
                        "deployment_id": deployment_id,
                        "ecosystem": exposure.ecosystem,
                        "package": exposure.package,
                        "version": version,
                    }
                    if len(
                        {self._plan_slot_key(item) for item in [*upgrades, candidate]}
                    ) > slots:
                        continue
                    proposed = {
                        (item["ecosystem"], item["package"]): item["version"]
                        for item in upgrades
                        if item["deployment_id"] == deployment_id
                    }
                    proposed[package_key] = version
                    if self._plan_requirement_violation_locked(deployment_id, proposed) is not None:
                        continue
                    upgrades.append(candidate)
                    added = True
                    break
                if added:
                    break
            if added:
                continue

            for _, deployment_id, _, exposure in ranked_exposures:
                package_key = (exposure.ecosystem, exposure.package)
                if any(
                    item["deployment_id"] == deployment_id
                    and (item["ecosystem"], item["package"]) == package_key
                    for item in upgrades
                ):
                    continue
                advisory = self._state.advisories[exposure.advisory_id]
                current = next(
                    package["version"]
                    for package in self._state.deployments[deployment_id].packages
                    if (package["ecosystem"], package["package"]) == package_key
                )
                for version in candidate_cache[deployment_id].get(package_key, []):
                    if version_in_any_range(version, advisory.ranges, exposure.ecosystem):
                        continue
                    bundle = self._dependency_bundle_locked(
                        deployment_id,
                        package_key,
                        version,
                        day,
                        slots,
                        upgrades,
                        candidate_cache[deployment_id],
                    )
                    if bundle:
                        upgrades.extend(bundle)
                        added = True
                        break
                if added:
                    break
            if not added:
                break

        return upgrades

    def _generate_plan_locked(self, day: int, slots: int) -> list[dict[str, str]]:
        if any(release.requires for release in self._state.releases.values()):
            return self._generate_dependency_plan_locked(day, slots)
        if slots == 0:
            return []

        frozen_deployments = frozenset(
            freeze.deployment_id
            for freeze in self._state.freezes
            if freeze.from_day <= day <= freeze.until
        )
        plan_cache_key = (
            day % 7,
            bisect_right(self._plan_event_days_locked(), day),
            slots,
            frozen_deployments,
        )
        cached_upgrades = self._plan_cache.get(plan_cache_key)
        if cached_upgrades is not None:
            return [
                {
                    "deployment_id": deployment_id,
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                }
                for deployment_id, ecosystem, package, version in cached_upgrades
            ]

        base_packages = self._plan_base_packages_locked()
        package_signatures = self._plan_package_signatures
        assert package_signatures is not None
        rank_event_index = bisect_right(self._plan_score_event_days_locked(), day)
        package_candidates = self._plan_rank_cache.get(rank_event_index)
        if package_candidates is None:
            if self._plan_rank_cache:
                package_candidates = next(iter(self._plan_rank_cache.values()))
            else:
                grouped_candidates: dict[
                    _PlanPackageSignature, _PlanPackageCandidates
                ] = {}
                for package_key, entries in base_packages.items():
                    signature = package_signatures[package_key]
                    if signature in grouped_candidates:
                        continue
                    candidate_index = self._plan_candidate_index_cache.get(signature)
                    if candidate_index is None:
                        candidate_index = self._plan_package_candidate_index_locked(
                            signature, entries
                        )
                        self._plan_candidate_index_cache[signature] = candidate_index
                    grouped_candidates[signature] = candidate_index

                package_candidates = grouped_candidates
            if len(self._plan_rank_cache) >= 8:
                self._plan_rank_cache.pop(next(iter(self._plan_rank_cache)))
            self._plan_rank_cache[rank_event_index] = package_candidates

        def ranked_group(multiplier: int, entries, candidate_index, mask):
            while mask:
                bit = mask & -mask
                mask ^= bit
                candidate_position = bit.bit_length() - 1
                entry_index, candidate_start, release_catalog = (
                    candidate_index.candidates[candidate_position]
                )
                base_weight, exposure, _, _ = entries[entry_index]
                yield (
                    -base_weight * multiplier,
                    exposure.deployment_id,
                    exposure.advisory_id,
                    exposure,
                    candidate_start,
                    release_catalog,
                )

        _, _, _, acceptances, _ = self._stage4_history_at_day_locked(day)
        accepted_keys = set(self._accepted_until_map(acceptances, day))

        def ranked_package(entries, candidate_index, day):
            active_mask = 0
            for position, (entry_index, _, _) in enumerate(candidate_index.candidates):
                exposure = entries[entry_index][1]
                if (exposure.deployment_id, exposure.advisory_id) not in accepted_keys:
                    active_mask |= 1 << position
            if active_mask == 0:
                return iter(())
            exploited_mask = candidate_index.exploited_masks[
                bisect_right(candidate_index.exploited_days, day)
            ]
            overdue_mask = candidate_index.overdue_masks[
                bisect_left(candidate_index.fix_by_days, day)
            ]
            release_mask = candidate_index.release_masks[
                bisect_right(candidate_index.release_days, day)
            ]
            not_exploited_mask = candidate_index.all_mask ^ exploited_mask
            not_overdue_mask = candidate_index.all_mask ^ overdue_mask
            ranked_groups = []
            for multiplier, mask in (
                    (
                        1,
                        not_exploited_mask & not_overdue_mask & release_mask,
                    ),
                    (
                        5,
                        not_exploited_mask & overdue_mask & release_mask,
                    ),
                    (
                        10,
                        exploited_mask & not_overdue_mask & release_mask,
                    ),
                    (
                        50,
                        exploited_mask & overdue_mask & release_mask,
                    ),
                ):
                active_candidates = mask & active_mask
                if active_candidates:
                    ranked_groups.append(
                        ranked_group(multiplier, entries, candidate_index, active_candidates)
                    )
            return merge(
                *ranked_groups,
                key=lambda item: (item[0], item[1], item[2]),
            )

        upgrades: list[dict[str, str]] = []
        upgraded_packages: set[tuple[str, str, str]] = set()
        occupied_slots: set[tuple[str, ...]] = set()
        day_of_week = day % 7
        candidate_heap = []
        heap_index = 0
        for package_key, entries in base_packages.items():
            deployment_id, _, _ = package_key
            deployment = self._state.deployments[deployment_id]
            if day_of_week not in deployment.windows or deployment_id in frozen_deployments:
                continue
            package_ranked = ranked_package(
                entries, package_candidates[package_signatures[package_key]], day
            )
            candidate = next(package_ranked, None)
            if candidate is not None:
                heappush(
                    candidate_heap,
                    (
                        candidate[0],
                        candidate[1],
                        candidate[2],
                        heap_index,
                        package_key,
                        package_ranked,
                        candidate,
                    ),
                )
                heap_index += 1

        while candidate_heap:
            _, deployment_id, _, _, package_key, package_ranked, candidate = heappop(
                candidate_heap
            )
            if package_key in upgraded_packages:
                continue
            _, _, _, exposure, candidate_start, release_catalog = candidate
            if exposure.ecosystem == "plain" and len(occupied_slots) >= slots:
                continue

            chosen: Optional[str] = None
            chosen_slot: Optional[tuple[str, ...]] = None
            release_versions = release_catalog[0]
            for release_index in range(candidate_start, len(release_versions)):
                version, release_day = release_versions[release_index]
                if release_day > day:
                    continue
                slot = (
                    ("plain", deployment_id, exposure.package)
                    if exposure.ecosystem == "plain"
                    else (exposure.ecosystem, exposure.package, version)
                )
                if slot not in occupied_slots and len(occupied_slots) >= slots:
                    continue
                chosen = version
                chosen_slot = slot
                break

            if chosen is None or chosen_slot is None:
                next_candidate = next(package_ranked, None)
                if next_candidate is not None:
                    heappush(
                        candidate_heap,
                        (
                            next_candidate[0],
                            next_candidate[1],
                            next_candidate[2],
                            heap_index,
                            package_key,
                            package_ranked,
                            next_candidate,
                        ),
                    )
                    heap_index += 1
                continue

            upgrades.append(
                {
                    "deployment_id": deployment_id,
                    "ecosystem": exposure.ecosystem,
                    "package": exposure.package,
                    "version": chosen,
                }
            )
            occupied_slots.add(chosen_slot)
            upgraded_packages.add(package_key)
            if self._plan_only_plain and len(occupied_slots) >= slots:
                break

        if len(self._plan_cache) >= 32:
            self._plan_cache.clear()
        self._plan_cache[plan_cache_key] = tuple(
            (
                upgrade["deployment_id"],
                upgrade["ecosystem"],
                upgrade["package"],
                upgrade["version"],
            )
            for upgrade in upgrades
        )
        return upgrades

    def op_create_plan(
        self,
        caller: str,
        key: str,
        path: str,
        body: dict[str, Any],
        day: int,
        slots: int,
    ) -> tuple[int, dict[str, Any]]:
        body_hash = self._hash_body(body)
        with self._lock:
            repeat = self._check_idempotency_locked(caller, key, path, body_hash)
            if repeat is not None:
                return repeat

            if day < self._state.highest_day:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "stale_time", "day is lower than highest accepted day"
                )

            if day in self._state.plans:
                return self._record_refusal_locked(
                    caller, key, path, body_hash, 409, "already_planned", "plan for this day already exists"
                )

            upgrades = self._generate_plan_locked(day, slots)
            plan = Plan(day=day, slots=slots, upgrades=upgrades)
            resp_body = {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

            self._begin()
            try:
                self._conn.execute(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    (day, slots, json.dumps(upgrades)),
                )
                new_highest = self._set_highest_day_tx(day)
                rec = self._save_idempotency_tx(caller, key, path, body_hash, 201, resp_body)
                self._commit(invalidate_plan_cache=False)
            except Exception:
                self._rollback()
                raise

            self._state.plans[day] = plan
            self._state.highest_day = new_highest
            self._state.idempotency_keys[(caller, key)] = rec
            return (201, resp_body)

    # --- Queries ---

    def _refresh_history_exposures_for_deployment_locked(
        self,
        deployment_id: str,
        packages: list[dict[str, str]],
        day: int,
        exposures: dict[tuple[str, str], OpenExposure],
    ) -> None:
        packages_by_key = {
            (package["ecosystem"], package["package"]): package for package in packages
        }
        for key, exposure in list(exposures.items()):
            if exposure.deployment_id != deployment_id:
                continue
            advisory = self._state.advisories[exposure.advisory_id]
            package = packages_by_key.get((exposure.ecosystem, exposure.package))
            if (
                package is None
                or not version_in_any_range(
                    package["version"], advisory.ranges, advisory.ecosystem
                )
            ):
                exposures.pop(key)
            else:
                exposures[key] = OpenExposure(
                    deployment_id=exposure.deployment_id,
                    advisory_id=exposure.advisory_id,
                    ecosystem=exposure.ecosystem,
                    package=exposure.package,
                    version=package["version"],
                    opened_day=exposure.opened_day,
                    fix_by=exposure.fix_by,
                )

        for package in packages:
            package_key = (package["ecosystem"], package["package"])
            for advisory_id in self._state.advisories_by_package.get(package_key, []):
                advisory = self._state.advisories[advisory_id]
                if (
                    advisory.published_day > day
                    or not version_in_any_range(
                        package["version"], advisory.ranges, advisory.ecosystem
                    )
                ):
                    continue
                exposure_key = (deployment_id, advisory_id)
                existing = exposures.get(exposure_key)
                if existing is None:
                    exposures[exposure_key] = OpenExposure(
                        deployment_id=deployment_id,
                        advisory_id=advisory_id,
                        ecosystem=package["ecosystem"],
                        package=package["package"],
                        version=package["version"],
                        opened_day=day,
                        fix_by=compute_fix_by(day, advisory.severity),
                    )
                elif existing.version != package["version"]:
                    exposures[exposure_key] = OpenExposure(
                        deployment_id=existing.deployment_id,
                        advisory_id=existing.advisory_id,
                        ecosystem=existing.ecosystem,
                        package=existing.package,
                        version=package["version"],
                        opened_day=existing.opened_day,
                        fix_by=existing.fix_by,
                    )

    def _history_at_day_locked(
        self, day: int
    ) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, str], OpenExposure]]:
        if day < self._state.history_floor:
            raise ValueError("as_of is outside the available history")
        deployments = deepcopy(self._state.history_deployments)
        exposures = deepcopy(self._state.history_open_exposures)
        scans_by_day: dict[int, list[Scan]] = {}
        for scan in self._state.scans[self._state.history_scan_count :]:
            if scan.day <= day:
                scans_by_day.setdefault(scan.day, []).append(scan)
        changes_by_day: dict[int, list[Change]] = {}
        for change in self._state.changes[self._state.history_change_count :]:
            if change.day <= day:
                changes_by_day.setdefault(change.day, []).append(change)
        new_advisories_by_day: dict[int, list[str]] = {}
        for advisory_id, advisory in self._state.advisories.items():
            if (
                advisory_id not in self._state.history_advisory_ids
                and advisory.published_day <= day
            ):
                new_advisories_by_day.setdefault(advisory.published_day, []).append(advisory_id)

        for event_day in sorted(
            set(scans_by_day) | set(changes_by_day) | set(new_advisories_by_day)
        ):
            for change in changes_by_day.get(event_day, []):
                snapshot = deployments[change.deployment_id]
                if change.criticality is not None:
                    snapshot["criticality"] = change.criticality
                if change.windows is not None:
                    snapshot["windows"] = list(change.windows)
            for scan in scans_by_day.get(event_day, []):
                snapshot = deployments[scan.deployment_id]
                snapshot["packages"] = deepcopy(scan.packages)
                snapshot["last_scan_day"] = scan.day
                self._refresh_history_exposures_for_deployment_locked(
                    scan.deployment_id, snapshot["packages"], event_day, exposures
                )
            for advisory_id in new_advisories_by_day.get(event_day, []):
                advisory = self._state.advisories[advisory_id]
                package_key = (advisory.ecosystem, advisory.package)
                for deployment_id, snapshot in deployments.items():
                    package = next(
                        (
                            item
                            for item in snapshot["packages"]
                            if (item["ecosystem"], item["package"]) == package_key
                        ),
                        None,
                    )
                    if package is None or not version_in_any_range(
                        package["version"], advisory.ranges, advisory.ecosystem
                    ):
                        continue
                    exposure_key = (deployment_id, advisory_id)
                    if exposure_key not in exposures:
                        exposures[exposure_key] = OpenExposure(
                            deployment_id=deployment_id,
                            advisory_id=advisory_id,
                            ecosystem=advisory.ecosystem,
                            package=advisory.package,
                            version=package["version"],
                            opened_day=event_day,
                            fix_by=compute_fix_by(event_day, advisory.severity),
                        )
        return deployments, exposures

    def _stage4_history_at_day_locked(
        self, day: int, known: Optional[int] = None
    ) -> tuple[
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
        dict[tuple[str, str], OpenExposure],
        list[dict[str, Any]],
        dict[tuple[str, str, str], dict[str, Any]],
    ]:
        if day < self._state.history_floor:
            raise ValueError("as_of is outside the available history")
        events = self._temporal_events_locked()
        cutoff_seq = None
        if known is not None:
            later_events = [
                event["seq"]
                for event in events
                if event["payload"].get("accepted_day", event["day"]) > known
            ]
            cutoff_seq = min(later_events) if later_events else None

        deployments = {
            deployment_id: {
                "criticality": self._state.history_deployments.get(
                    deployment_id, {"criticality": deployment.criticality}
                )["criticality"],
                "windows": list(
                    self._state.history_deployments.get(
                        deployment_id, {"windows": deployment.windows}
                    )["windows"]
                ),
                "packages": [],
                "last_scan_day": None,
            }
            for deployment_id, deployment in self._state.deployments.items()
        }
        advisories: dict[str, dict[str, Any]] = {}
        releases: dict[tuple[str, str, str], dict[str, Any]] = {}
        exposures: dict[tuple[str, str], OpenExposure] = {}
        acceptances: list[dict[str, Any]] = []
        advisories_by_package: dict[tuple[str, str], list[str]] = {}
        deployments_by_package: dict[tuple[str, str], set[str]] = {}
        exposures_by_deployment: dict[str, set[tuple[str, str]]] = {}

        def remove_exposure(key: tuple[str, str]) -> None:
            if exposures.pop(key, None) is not None:
                exposures_by_deployment.get(key[0], set()).discard(key)

        def refresh_exposure(
            deployment_id: str,
            advisory_id: str,
            event_day: int,
            previous: Optional[OpenExposure] = None,
        ) -> None:
            key = (deployment_id, advisory_id)
            snapshot = deployments[deployment_id]
            advisory = advisories[advisory_id]
            package_key = (advisory["ecosystem"], advisory["package"])
            package = next(
                (
                    item
                    for item in snapshot["packages"]
                    if (item["ecosystem"], item["package"]) == package_key
                ),
                None,
            )
            withdrawn_day = advisory.get("withdrawn_day")
            if (
                package is None
                or advisory["published_day"] > event_day
                or withdrawn_day is not None and withdrawn_day <= event_day
                or not version_in_any_range(
                    package["version"], advisory["ranges"], advisory["ecosystem"]
                )
            ):
                remove_exposure(key)
                return

            existing = previous if previous is not None else exposures.get(key)
            opened_day = existing.opened_day if existing is not None else event_day
            exposures[key] = OpenExposure(
                deployment_id=deployment_id,
                advisory_id=advisory_id,
                ecosystem=advisory["ecosystem"],
                package=advisory["package"],
                version=package["version"],
                opened_day=opened_day,
                fix_by=compute_fix_by(opened_day, advisory["severity"]),
            )
            exposures_by_deployment.setdefault(deployment_id, set()).add(key)

        def refresh_deployment_exposures(deployment_id: str, event_day: int) -> None:
            previous_keys = list(exposures_by_deployment.get(deployment_id, ()))
            previous = {key: exposures[key] for key in previous_keys}
            for key in previous_keys:
                remove_exposure(key)
            for package in deployments[deployment_id]["packages"]:
                package_key = (package["ecosystem"], package["package"])
                for advisory_id in advisories_by_package.get(package_key, ()):
                    key = (deployment_id, advisory_id)
                    refresh_exposure(
                        deployment_id, advisory_id, event_day, previous.get(key)
                    )

        def refresh_advisory_exposures(advisory_id: str, event_day: int) -> None:
            advisory = advisories[advisory_id]
            package_key = (advisory["ecosystem"], advisory["package"])
            for deployment_id in deployments_by_package.get(package_key, ()):
                refresh_exposure(deployment_id, advisory_id, event_day)

        visible_events = sorted(
            (
                event
                for event in events
                if event["day"] <= day
                and (cutoff_seq is None or event["seq"] < cutoff_seq)
            ),
            key=lambda event: (event["day"], event["seq"]),
        )
        for event in visible_events:
            event_day = event["day"]
            payload = event["payload"]
            kind = event["kind"]
            if kind == "release":
                releases[(payload["ecosystem"], payload["package"], payload["version"])] = (
                    deepcopy(payload)
                )
            elif kind == "advisory":
                advisory_id = payload["advisory_id"]
                advisories[advisory_id] = {
                    **deepcopy(payload),
                    "exploited_day": None,
                    "amended_day": None,
                    "withdrawn_day": None,
                }
                package_key = (payload["ecosystem"], payload["package"])
                advisories_by_package.setdefault(package_key, []).append(advisory_id)
                refresh_advisory_exposures(advisory_id, event_day)
            elif kind == "amendment":
                advisory = advisories.get(payload["advisory_id"])
                if advisory is not None:
                    if "ranges" in payload:
                        advisory["ranges"] = deepcopy(payload["ranges"])
                    if "severity" in payload:
                        advisory["severity"] = payload["severity"]
                    advisory["amended_day"] = event_day
                    refresh_advisory_exposures(payload["advisory_id"], event_day)
            elif kind == "withdrawal":
                advisory = advisories.get(payload["advisory_id"])
                if advisory is not None:
                    advisory["withdrawn_day"] = event_day
                    refresh_advisory_exposures(payload["advisory_id"], event_day)
            elif kind == "exploited":
                advisory = advisories.get(payload["advisory_id"])
                if advisory is not None:
                    advisory["exploited_day"] = payload["since"]
            elif kind == "scan":
                deployment_id = payload["deployment_id"]
                if deployment_id in deployments:
                    snapshot = deployments[deployment_id]
                    for package in snapshot["packages"]:
                        package_key = (package["ecosystem"], package["package"])
                        deployments_by_package.get(package_key, set()).discard(deployment_id)
                    snapshot["packages"] = deepcopy(payload["packages"])
                    snapshot["last_scan_day"] = event_day
                    for package in snapshot["packages"]:
                        package_key = (package["ecosystem"], package["package"])
                        deployments_by_package.setdefault(package_key, set()).add(
                            deployment_id
                        )
                    refresh_deployment_exposures(deployment_id, event_day)
            elif kind == "change":
                deployment_id = payload["deployment_id"]
                if deployment_id in deployments:
                    snapshot = deployments[deployment_id]
                    if payload.get("criticality") is not None:
                        snapshot["criticality"] = payload["criticality"]
                    if payload.get("windows") is not None:
                        snapshot["windows"] = list(payload["windows"])
            elif kind == "acceptance":
                acceptances.append(deepcopy(payload))

        for exposure in exposures.values():
            advisory = advisories.get(exposure.advisory_id)
            if advisory is not None:
                exposure.fix_by = compute_fix_by(exposure.opened_day, advisory["severity"])
        return deployments, advisories, exposures, acceptances, releases

    def _top_level_via_locked(
        self,
        packages: list[dict[str, str]],
        target: tuple[str, str],
        releases: Optional[dict[tuple[str, str, str], dict[str, Any]]] = None,
    ) -> list[str]:
        installed = {
            (package["ecosystem"], package["package"]): package["version"]
            for package in packages
        }
        edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        required: set[tuple[str, str]] = set()
        for package_key, version in installed.items():
            # Scans may use an equivalent spelling (e.g. Wren build metadata).
            # Resolve the release identity, then restrict its data to the replay.
            release = self._state.get_release(*package_key, version)
            if release is None:
                continue
            if releases is None:
                requirements = release.requires
            else:
                historical = releases.get((*package_key, release.version))
                if historical is None:
                    continue
                requirements = historical["requires"]
            edges[package_key] = []
            for requirement in requirements:
                dependency = (package_key[0], requirement["package"])
                # A declaration defines reachability even when its range does not hold.
                if dependency in installed:
                    edges[package_key].append(dependency)
                    required.add(dependency)

        roots = sorted(set(installed) - required)
        via: list[str] = []
        for root in roots:
            visited: set[tuple[str, str]] = set()
            pending = [root]
            while pending:
                package_key = pending.pop()
                if package_key in visited:
                    continue
                visited.add(package_key)
                pending.extend(edges.get(package_key, []))
            if target in visited and root[1] not in via:
                via.append(root[1])
        return via

    def _exposure_response_locked(
        self,
        exposure: OpenExposure,
        day: int,
        packages: list[dict[str, str]],
    ) -> dict[str, Any]:
        advisory = self._state.advisories[exposure.advisory_id]
        return {
            "deployment_id": exposure.deployment_id,
            "advisory_id": exposure.advisory_id,
            "ecosystem": exposure.ecosystem,
            "package": exposure.package,
            "version": exposure.version,
            "opened_day": exposure.opened_day,
            "fix_by": exposure.fix_by,
            "exploited": advisory.exploited_day is not None and advisory.exploited_day <= day,
            "overdue": day > exposure.fix_by,
            "via": self._top_level_via_locked(
                packages, (exposure.ecosystem, exposure.package)
            ),
        }

    def get_exposures(
        self,
        team_id: Optional[str],
        deployment_id: Optional[str],
        limit: int,
        after: Optional[tuple[str, str]],
        ecosystem: Optional[str] = None,
        as_of: Optional[int] = None,
        known: Optional[int] = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        with self._lock:
            if as_of is not None:
                deployments, advisories, historical_exposures, acceptances, releases = (
                    self._stage4_history_at_day_locked(as_of, known)
                )
                accepted_until = self._accepted_until_map(acceptances, as_of)
                keys = [
                    key
                    for key in sorted(historical_exposures)
                    if (deployment_id is None or key[0] == deployment_id)
                    and (team_id is None or self._state.deployments[key[0]].team_id == team_id)
                    and (
                        ecosystem is None
                        or historical_exposures[key].ecosystem == ecosystem
                    )
                    and (after is None or key > after)
                ]
                page_keys = keys[: limit + 1]
                has_more = len(page_keys) > limit
                result: list[dict[str, Any]] = []
                for key in page_keys[:limit]:
                    exposure = historical_exposures[key]
                    advisory = advisories[exposure.advisory_id]
                    accepted_until_day = accepted_until.get(key)
                    accepted = accepted_until_day is not None
                    result.append(
                        {
                            "deployment_id": exposure.deployment_id,
                            "advisory_id": exposure.advisory_id,
                            "ecosystem": exposure.ecosystem,
                            "package": exposure.package,
                            "version": exposure.version,
                            "opened_day": exposure.opened_day,
                            "fix_by": exposure.fix_by,
                            "exploited": advisory["exploited_day"] is not None
                            and advisory["exploited_day"] <= as_of,
                            "overdue": as_of > exposure.fix_by and not accepted,
                            "accepted_until": accepted_until_day,
                            "via": self._top_level_via_locked(
                                deployments[key[0]]["packages"],
                                (exposure.ecosystem, exposure.package),
                                releases,
                            ),
                        }
                    )
                return result, has_more

            query_cache = self._get_query_cache_locked()
            day = self._state.highest_day
            if deployment_id is not None:
                if ecosystem is not None:
                    keys = query_cache["by_deployment_ecosystem"].get(
                        (deployment_id, ecosystem), []
                    )
                else:
                    keys = query_cache["by_deployment"].get(deployment_id, [])
            elif team_id is not None:
                if ecosystem is not None:
                    keys = query_cache["by_team_ecosystem"].get((team_id, ecosystem), [])
                else:
                    keys = query_cache["by_team"].get(team_id, [])
            else:
                keys = (
                    query_cache["by_ecosystem"].get(ecosystem, [])
                    if ecosystem is not None
                    else query_cache["all"]
                )

            start = bisect_right(keys, after) if after is not None else 0
            page_keys: list[tuple[str, str]] = []
            index = start
            while index < len(keys) and len(page_keys) <= limit:
                key = keys[index]
                index += 1
                if (
                    team_id is not None
                    and deployment_id is not None
                    and self._state.deployments[key[0]].team_id != team_id
                ):
                    continue
                page_keys.append(key)

            has_more = len(page_keys) > limit
            result: list[dict[str, Any]] = []
            for key in page_keys[:limit]:
                exp = self._state.open_exposures[key]
                adv = self._state.advisories[exp.advisory_id]
                result.append(
                    {
                        "deployment_id": exp.deployment_id,
                        "advisory_id": exp.advisory_id,
                        "ecosystem": exp.ecosystem,
                        "package": exp.package,
                        "version": exp.version,
                        "opened_day": exp.opened_day,
                        "fix_by": exp.fix_by,
                        "exploited": adv.exploited_day is not None and adv.exploited_day <= day,
                        "overdue": day > exp.fix_by and key not in query_cache["accepted_until"],
                        "accepted_until": query_cache["accepted_until"].get(key),
                        "via": self._top_level_via_locked(
                            self._state.deployments[exp.deployment_id].packages,
                            (exp.ecosystem, exp.package),
                        ),
                    }
                )
            return result, has_more

    def _get_query_cache_locked(self) -> dict[str, Any]:
        if self._query_cache is None:
            all_keys: list[tuple[str, str]] = []
            by_deployment: dict[str, list[tuple[str, str]]] = {}
            by_team: dict[str, list[tuple[str, str]]] = {}
            by_ecosystem: dict[str, list[tuple[str, str]]] = {}
            by_deployment_ecosystem: dict[tuple[str, str], list[tuple[str, str]]] = {}
            by_team_ecosystem: dict[tuple[str, str], list[tuple[str, str]]] = {}
            day = self._state.highest_day
            overdue_count = 0
            exploited_count = 0
            risk = 0
            _, _, _, acceptances, _ = self._stage4_history_at_day_locked(day)
            accepted_until = self._accepted_until_map(acceptances, day)

            for key in sorted(self._state.open_exposures):
                exp = self._state.open_exposures[key]
                dep = self._state.deployments[exp.deployment_id]
                adv = self._state.advisories[exp.advisory_id]
                is_exploited = adv.exploited_day is not None
                accepted = key in accepted_until
                is_overdue = day > exp.fix_by and not accepted
                if is_overdue:
                    overdue_count += 1
                if is_exploited:
                    exploited_count += 1
                if not accepted:
                    risk += compute_weight(
                        dep.criticality,
                        adv.severity,
                        is_exploited and adv.exploited_day <= day,
                        is_overdue,
                    )

                all_keys.append(key)
                by_deployment.setdefault(exp.deployment_id, []).append(key)
                by_team.setdefault(dep.team_id, []).append(key)
                by_ecosystem.setdefault(exp.ecosystem, []).append(key)
                by_deployment_ecosystem.setdefault(
                    (exp.deployment_id, exp.ecosystem), []
                ).append(key)
                by_team_ecosystem.setdefault((dep.team_id, exp.ecosystem), []).append(key)

            self._query_cache = {
                "all": all_keys,
                "by_deployment": by_deployment,
                "by_team": by_team,
                "by_ecosystem": by_ecosystem,
                "by_deployment_ecosystem": by_deployment_ecosystem,
                "by_team_ecosystem": by_team_ecosystem,
                "accepted_until": accepted_until,
                "summary": {
                    "day": day,
                    "open_exposures": len(all_keys),
                    "overdue": overdue_count,
                    "exploited_open": exploited_count,
                    "risk": risk,
                },
            }
        return self._query_cache

    @staticmethod
    def _accepted_until_map(
        acceptances: list[dict[str, Any]], day: int
    ) -> dict[tuple[str, str], int]:
        result: dict[tuple[str, str], int] = {}
        for acceptance in acceptances:
            if acceptance["from"] <= day <= acceptance["until"]:
                key = (acceptance["deployment_id"], acceptance["advisory_id"])
                result[key] = max(result.get(key, 0), acceptance["until"])
        return result

    def compute_summary(
        self, as_of: Optional[int] = None, known: Optional[int] = None
    ) -> dict[str, Any]:
        with self._lock:
            if as_of is not None:
                deployments, advisories, exposures, acceptances, _ = (
                    self._stage4_history_at_day_locked(as_of, known)
                )
                accepted_until = self._accepted_until_map(acceptances, as_of)
                overdue = 0
                exploited_open = 0
                risk = 0
                for exposure in exposures.values():
                    advisory = advisories[exposure.advisory_id]
                    is_exploited = (
                        advisory["exploited_day"] is not None
                        and advisory["exploited_day"] <= as_of
                    )
                    accepted = (exposure.deployment_id, exposure.advisory_id) in accepted_until
                    is_overdue = as_of > exposure.fix_by and not accepted
                    overdue += int(is_overdue)
                    exploited_open += int(is_exploited)
                    if not accepted:
                        risk += compute_weight(
                            deployments[exposure.deployment_id]["criticality"],
                            advisory["severity"],
                            is_exploited,
                            is_overdue,
                        )
                return {
                    "day": as_of,
                    "open_exposures": len(exposures),
                    "overdue": overdue,
                    "exploited_open": exploited_open,
                    "risk": risk,
                }
            return dict(self._get_query_cache_locked()["summary"])

    # --- Test state endpoints ---

    def reset(
        self,
        teams: list[dict[str, str]],
        deployments: list[dict[str, Any]],
        feed_token: str,
        scanner_token: str,
        ops_token: str,
    ) -> None:
        new_state = ServiceState()
        new_state.highest_day = 0
        new_state.feed_token = feed_token
        new_state.scanner_token = scanner_token
        new_state.ops_token = ops_token
        new_state.used_tokens = {feed_token, scanner_token, ops_token}
        for t in teams:
            new_state.teams[t["team_id"]] = Team(team_id=t["team_id"], token=t["token"])
            new_state.used_tokens.add(t["token"])
        for d in deployments:
            new_state.deployments[d["deployment_id"]] = Deployment(
                deployment_id=d["deployment_id"],
                team_id=d["team_id"],
                criticality=d["criticality"],
                windows=sorted(d["windows"]),
            )
        new_state.rebuild_indexes()
        new_state.capture_history_anchor(0)

        with self._lock:
            self._begin()
            try:
                self._write_full_state_tx(new_state)
                self._commit()
            except Exception:
                self._rollback()
                raise
            self._state = new_state

    def export_state(self) -> dict[str, Any]:
        with self._lock:
            state = deepcopy(self._state)
            state.temporal_events = self._temporal_events_locked()
            return state.to_export_dict()

    def import_state(self, data: Any) -> None:
        new_state = ServiceState.from_export_dict(data)
        with self._lock:
            self._begin()
            try:
                self._write_full_state_tx(new_state)
                self._commit()
            except Exception:
                self._rollback()
                raise
            self._state = new_state
