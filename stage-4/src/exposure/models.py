"""Data models and validation for the Exposure service."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# --- Validation patterns ---
# Use \A...\Z and [0-9] to avoid trailing-newline $ matches and Unicode digits.
PACKAGE_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
VERSION_RE = re.compile(rf"\A({NUMBER})\.({NUMBER})\.({NUMBER})\Z")
WREN_RE = re.compile(
    rf"\A(?P<core>{NUMBER}\.{NUMBER}\.{NUMBER})"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)
HERON_RE = re.compile(
    rf"\A(?:(?P<epoch>{NUMBER})!)?"
    rf"(?P<release>{NUMBER}(?:\.{NUMBER}){{0,4}})"
    rf"(?:(?P<kind>rc|a|b)(?P<number>{NUMBER})|\.(?P<dot_kind>post|dev)(?P<dot_number>{NUMBER}))?\Z"
)
CRANE_RE = re.compile(
    r"\A(?:(?P<epoch>[0-9]+):)?"
    r"(?P<upstream>[0-9A-Za-z.+~]+)"
    r"(?:-(?P<revision>[0-9A-Za-z.+~]+))?\Z"
)
ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def validate_package_name(v: str) -> str:
    if not isinstance(v, str) or not PACKAGE_NAME_RE.match(v):
        raise ValueError("invalid package name")
    return v


def validate_id(v: str) -> str:
    if not isinstance(v, str) or not ID_RE.match(v):
        raise ValueError("invalid id")
    return v


def validate_ecosystem(v: str) -> str:
    if not isinstance(v, str) or v not in ECOSYSTEMS:
        raise ValueError("invalid ecosystem")
    return v


def _number(value: str, *, leading_zero: bool = False) -> int:
    if len(value) > 9 or (not leading_zero and len(value) > 1 and value[0] == "0"):
        raise ValueError("invalid version number")
    if not value.isascii() or not value.isdigit():
        raise ValueError("invalid version number")
    return int(value)


def parse_version(v: str, ecosystem: str = "plain") -> tuple:
    """Parse an ecosystem version into a comparable representation."""
    if not isinstance(v, str) or len(v) > 64:
        raise ValueError("invalid version")
    validate_ecosystem(ecosystem)
    return _parse_version_cached(v, ecosystem)


@lru_cache(maxsize=16384)
def _parse_version_cached(v: str, ecosystem: str) -> tuple:
    if ecosystem == "plain":
        match = VERSION_RE.fullmatch(v)
        if match is None:
            raise ValueError("invalid version")
        return tuple(int(part) for part in match.groups())

    if ecosystem == "wren":
        match = WREN_RE.fullmatch(v)
        if match is None:
            raise ValueError("invalid version")
        core = tuple(int(part) for part in match.group("core").split("."))
        pre = match.group("pre")
        identifiers: Optional[tuple[tuple[str, Any], ...]] = None
        if pre is not None:
            parsed = []
            for identifier in pre.split("."):
                if identifier.isdigit():
                    parsed.append(("numeric", _number(identifier)))
                else:
                    parsed.append(("text", identifier))
            identifiers = tuple(parsed)
        return core, identifiers

    if ecosystem == "heron":
        match = HERON_RE.fullmatch(v)
        if match is None:
            raise ValueError("invalid version")
        epoch = int(match.group("epoch") or "0")
        release = tuple(int(part) for part in match.group("release").split("."))
        kind = match.group("kind") or match.group("dot_kind")
        number = match.group("number") or match.group("dot_number")
        if kind is not None and number is not None:
            suffix_number = int(number)
            suffix_kind = {"dev": 0, "a": 1, "b": 2, "rc": 3, "post": 5}[kind]
        else:
            suffix_kind = 4
            suffix_number = 0
        return epoch, release, suffix_kind, suffix_number

    match = CRANE_RE.fullmatch(v)
    if match is None:
        raise ValueError("invalid version")
    epoch_text = match.group("epoch")
    upstream = match.group("upstream")
    revision = match.group("revision") or "0"
    if not upstream[0].isdigit():
        raise ValueError("invalid version")
    for part in (upstream, revision):
        if any(len(run) > 9 for run in re.findall(r"[0-9]+", part)):
            raise ValueError("invalid version number")
    if epoch_text is not None:
        _number(epoch_text)
    return int(epoch_text or "0"), upstream, revision


def validate_version(v: str, ecosystem: str = "plain") -> str:
    parse_version(v, ecosystem)
    return v


def _compare_crane_parts(left: str, right: str) -> int:
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            a = left[i] if i < len(left) and not left[i].isdigit() else None
            b = right[j] if j < len(right) and not right[j].isdigit() else None
            rank = lambda char: 0 if char == "~" else 1 if char is None else 3 if char == "." else 4 if char == "+" else 2
            ra, rb = rank(a), rank(b)
            if ra != rb:
                return -1 if ra < rb else 1
            if ra == 2 and a != b:
                return -1 if a < b else 1
            if a is not None:
                i += 1
            if b is not None:
                j += 1

        a_start, b_start = i, j
        while i < len(left) and left[i].isdigit():
            i += 1
        while j < len(right) and right[j].isdigit():
            j += 1
        a_num = int(left[a_start:i] or "0")
        b_num = int(right[b_start:j] or "0")
        if a_num != b_num:
            return -1 if a_num < b_num else 1
    return 0


def validate_idempotency_key(v: str) -> str:
    if not isinstance(v, str) or not (1 <= len(v) <= 200):
        raise ValueError("invalid idempotency key")
    return v


def version_compare(v1: str, v2: str, ecosystem: str = "plain") -> int:
    """Compare two versions. Returns -1, 0, or 1."""
    p1 = parse_version(v1, ecosystem)
    p2 = parse_version(v2, ecosystem)
    if ecosystem == "plain":
        return (p1 > p2) - (p1 < p2)
    if ecosystem == "wren":
        if p1[0] != p2[0]:
            return (p1[0] > p2[0]) - (p1[0] < p2[0])
        a, b = p1[1], p2[1]
        if a is None or b is None:
            return 0 if a is b else (1 if a is None else -1)
        for left, right in zip(a, b):
            if left[0] != right[0]:
                return 1 if left[0] == "numeric" else -1
            if left[1] != right[1]:
                return (left[1] > right[1]) - (left[1] < right[1])
        return (len(a) > len(b)) - (len(a) < len(b))
    if ecosystem == "heron":
        if p1[0] != p2[0]:
            return (p1[0] > p2[0]) - (p1[0] < p2[0])
        for left, right in zip(p1[1], p2[1]):
            if left != right:
                return (left > right) - (left < right)
        length = max(len(p1[1]), len(p2[1]))
        for index in range(min(len(p1[1]), len(p2[1])), length):
            left = p1[1][index] if index < len(p1[1]) else 0
            right = p2[1][index] if index < len(p2[1]) else 0
            if left != right:
                return (left > right) - (left < right)
        return (p1[2:] > p2[2:]) - (p1[2:] < p2[2:])
    if p1[0] != p2[0]:
        return (p1[0] > p2[0]) - (p1[0] < p2[0])
    upstream_order = _compare_crane_parts(p1[1], p2[1])
    return upstream_order or _compare_crane_parts(p1[2], p2[2])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


# --- Request/Response Models ---


class RangeModel(StrictModel):
    introduced: Optional[str]
    fixed: Optional[str]


class ReleaseRequirement(StrictModel):
    package: str
    range: RangeModel

    @field_validator("package")
    @classmethod
    def _val_package(cls, v: str) -> str:
        return validate_package_name(v)


class ReleaseRequest(StrictModel):
    package: str
    version: str
    day: int = Field(..., ge=0)
    ecosystem: str = "plain"
    requires: list[ReleaseRequirement] = Field(default_factory=list, max_length=10)

    @field_validator("package")
    @classmethod
    def _val_package(cls, v: str) -> str:
        return validate_package_name(v)

    @field_validator("ecosystem")
    @classmethod
    def _val_ecosystem(cls, v: str) -> str:
        return validate_ecosystem(v)

    @model_validator(mode="after")
    def _val_version(self) -> "ReleaseRequest":
        validate_version(self.version, self.ecosystem)
        seen: set[str] = set()
        for requirement in self.requires:
            if requirement.package == self.package or requirement.package in seen:
                raise ValueError("invalid or duplicate required package")
            seen.add(requirement.package)
            range_model = requirement.range
            if range_model.introduced is not None:
                validate_version(range_model.introduced, self.ecosystem)
            if range_model.fixed is not None:
                validate_version(range_model.fixed, self.ecosystem)
            if (
                range_model.introduced is not None
                and range_model.fixed is not None
                and version_compare(
                    range_model.introduced, range_model.fixed, self.ecosystem
                ) >= 0
            ):
                raise ValueError("required range introduced must be older than fixed")
        return self


class AdvisoryRequest(StrictModel):
    advisory_id: str
    package: str
    ranges: list[RangeModel] = Field(..., min_length=1, max_length=10)
    severity: int = Field(..., ge=0, le=100)
    likelihood: int = Field(..., ge=0, le=1000)
    day: int = Field(..., ge=0)
    ecosystem: str = "plain"

    @field_validator("advisory_id")
    @classmethod
    def _val_advisory_id(cls, v: str) -> str:
        return validate_id(v)

    @field_validator("package")
    @classmethod
    def _val_package(cls, v: str) -> str:
        return validate_package_name(v)

    @field_validator("ecosystem")
    @classmethod
    def _val_ecosystem(cls, v: str) -> str:
        return validate_ecosystem(v)

    @model_validator(mode="after")
    def _validate_ranges(self) -> "AdvisoryRequest":
        for item in self.ranges:
            if item.introduced is not None:
                validate_version(item.introduced, self.ecosystem)
            if item.fixed is not None:
                validate_version(item.fixed, self.ecosystem)
            if item.introduced is not None and item.fixed is not None:
                if version_compare(item.introduced, item.fixed, self.ecosystem) >= 0:
                    raise ValueError("introduced must be older than fixed")
        return self


class AmendmentRequest(StrictModel):
    day: int = Field(..., ge=0)
    ranges: Optional[list[RangeModel]] = Field(default=None, min_length=1, max_length=10)
    severity: Optional[int] = Field(default=None, ge=0, le=100)

    @model_validator(mode="before")
    @classmethod
    def _reject_null_values(cls, data: object) -> object:
        if isinstance(data, dict):
            if "ranges" in data and data["ranges"] is None:
                raise ValueError("ranges cannot be null")
            if "severity" in data and data["severity"] is None:
                raise ValueError("severity cannot be null")
        return data

    @model_validator(mode="after")
    def _require_amendment(self) -> "AmendmentRequest":
        if self.ranges is None and self.severity is None:
            raise ValueError("at least one of ranges or severity is required")
        return self


class WithdrawalRequest(StrictModel):
    day: int = Field(..., ge=0)


class ExploitedRequest(StrictModel):
    day: int = Field(..., ge=0)
    since: Optional[int] = Field(default=None, ge=0)

    @model_validator(mode="before")
    @classmethod
    def _reject_null_since(cls, data: object) -> object:
        if isinstance(data, dict) and "since" in data and data["since"] is None:
            raise ValueError("since cannot be null")
        return data

    @model_validator(mode="after")
    def _validate_since(self) -> "ExploitedRequest":
        if self.since is not None and self.since > self.day:
            raise ValueError("since must not be later than day")
        return self


class AcceptanceRequest(StrictModel):
    deployment_id: str
    advisory_id: str
    until: int = Field(..., ge=0)
    day: int = Field(..., ge=0)

    @field_validator("deployment_id", "advisory_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @model_validator(mode="after")
    def _validate_until(self) -> "AcceptanceRequest":
        if self.until < self.day:
            raise ValueError("until must be at least day")
        return self


class ScanPackageItem(StrictModel):
    package: str
    version: str
    ecosystem: str = "plain"

    @field_validator("package")
    @classmethod
    def _val_package(cls, v: str) -> str:
        return validate_package_name(v)

    @field_validator("ecosystem")
    @classmethod
    def _val_ecosystem(cls, v: str) -> str:
        return validate_ecosystem(v)

    @model_validator(mode="after")
    def _val_version(self) -> "ScanPackageItem":
        validate_version(self.version, self.ecosystem)
        return self


class ScanRequest(StrictModel):
    day: int = Field(..., ge=0)
    packages: list[ScanPackageItem]

    @field_validator("packages")
    @classmethod
    def _val_packages(cls, v: list[ScanPackageItem]) -> list[ScanPackageItem]:
        seen: set[tuple[str, str]] = set()
        for pkg in v:
            key = (pkg.ecosystem, pkg.package)
            if key in seen:
                raise ValueError("duplicate package in scan")
            seen.add(key)
        return v


class YankRequest(StrictModel):
    package: str
    version: str
    day: int = Field(..., ge=0)
    ecosystem: str = "plain"

    @field_validator("package")
    @classmethod
    def _val_package(cls, v: str) -> str:
        return validate_package_name(v)

    @field_validator("ecosystem")
    @classmethod
    def _val_ecosystem(cls, v: str) -> str:
        return validate_ecosystem(v)

    @model_validator(mode="after")
    def _val_version(self) -> "YankRequest":
        validate_version(self.version, self.ecosystem)
        return self


class FreezeRequest(StrictModel):
    deployment_id: str
    from_day: int = Field(..., alias="from", ge=0)
    until: int = Field(..., ge=0)
    day: int = Field(..., ge=0)

    @field_validator("deployment_id")
    @classmethod
    def _val_deployment_id(cls, v: str) -> str:
        return validate_id(v)

    @model_validator(mode="after")
    def _validate_days(self) -> "FreezeRequest":
        if self.from_day < self.day or self.until < self.from_day:
            raise ValueError("invalid freeze day range")
        return self


class ChangeRequest(StrictModel):
    day: int = Field(..., ge=0)
    criticality: Optional[int] = Field(default=None, ge=1, le=5)
    windows: Optional[list[int]] = None

    @model_validator(mode="before")
    @classmethod
    def _reject_explicit_nulls(cls, data: object) -> object:
        if isinstance(data, dict):
            if "criticality" in data and data["criticality"] is None:
                raise ValueError("criticality cannot be null")
            if "windows" in data and data["windows"] is None:
                raise ValueError("windows cannot be null")
        return data

    @field_validator("windows")
    @classmethod
    def _val_windows(cls, v: Optional[list[int]]) -> Optional[list[int]]:
        if v is not None:
            if not v:
                raise ValueError("windows must be non-empty")
            if len(set(v)) != len(v):
                raise ValueError("windows must be distinct")
            for w in v:
                if w < 0 or w > 6:
                    raise ValueError("window must be 0-6")
        return v

    @model_validator(mode="after")
    def _check_at_least_one(self) -> "ChangeRequest":
        if self.criticality is None and self.windows is None:
            raise ValueError("must provide criticality or windows")
        return self


class TokenRequest(StrictModel):
    token: str = Field(..., min_length=1)
    day: int = Field(..., ge=0)
    team_id: Optional[str] = None
    role: Optional[Literal["feed", "scanner"]] = None

    @model_validator(mode="before")
    @classmethod
    def _check_target_before(cls, data: object) -> object:
        if isinstance(data, dict):
            has_team = "team_id" in data
            has_role = "role" in data
            if has_team == has_role:
                raise ValueError("must specify exactly one of role or team_id")
            if has_team and data["team_id"] is None:
                raise ValueError("team_id cannot be null")
            if has_role and data["role"] is None:
                raise ValueError("role cannot be null")
        return data

    @field_validator("team_id")
    @classmethod
    def _val_team_id(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return validate_id(v)
        return v


class PlanRequest(StrictModel):
    day: int = Field(..., ge=0)
    slots: int = Field(..., ge=0, le=1000)


class ResetTeamItem(StrictModel):
    team_id: str
    token: str = Field(..., min_length=1)

    @field_validator("team_id")
    @classmethod
    def _val_team_id(cls, v: str) -> str:
        return validate_id(v)


class ResetDeploymentItem(StrictModel):
    deployment_id: str
    team_id: str
    criticality: int = Field(..., ge=1, le=5)
    windows: list[int]

    @field_validator("deployment_id", "team_id")
    @classmethod
    def _val_ids(cls, v: str) -> str:
        return validate_id(v)

    @field_validator("windows")
    @classmethod
    def _val_windows(cls, v: list[int]) -> list[int]:
        if not v:
            raise ValueError("windows must be non-empty")
        if len(set(v)) != len(v):
            raise ValueError("windows must be distinct")
        for w in v:
            if w < 0 or w > 6:
                raise ValueError("window must be 0-6")
        return v


class ResetRequest(StrictModel):
    teams: list[ResetTeamItem]
    deployments: list[ResetDeploymentItem]
    feed_token: str = Field(..., min_length=1)
    scanner_token: str = Field(..., min_length=1)
    ops_token: str = Field(..., min_length=1)

    @model_validator(mode="after")
    def _validate_reset(self) -> "ResetRequest":
        team_ids: set[str] = set()
        tokens: list[str] = [self.feed_token, self.scanner_token, self.ops_token]
        for t in self.teams:
            if t.team_id in team_ids:
                raise ValueError("duplicate team_id")
            team_ids.add(t.team_id)
            tokens.append(t.token)
        dep_ids: set[str] = set()
        for d in self.deployments:
            if d.deployment_id in dep_ids:
                raise ValueError("duplicate deployment_id")
            dep_ids.add(d.deployment_id)
            if d.team_id not in team_ids:
                raise ValueError("deployment team_id unknown")
        if len(set(tokens)) != len(tokens):
            raise ValueError("tokens must be unique")
        return self


# --- Internal storage models ---


@dataclass
class Team:
    team_id: str
    token: str


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: list[dict[str, str]] = field(default_factory=list)
    last_scan_day: Optional[int] = None


@dataclass
class Release:
    package: str
    version: str
    day: int
    ecosystem: str = "plain"
    requires: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Advisory:
    advisory_id: str
    package: str
    ranges: list[dict[str, Optional[str]]]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None
    ecosystem: str = "plain"
    amended_day: Optional[int] = None
    withdrawn_day: Optional[int] = None


@dataclass
class OpenExposure:
    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int
    ecosystem: str = "plain"


@dataclass
class Scan:
    deployment_id: str
    day: int
    packages: list[dict[str, str]]


@dataclass
class Change:
    deployment_id: str
    day: int
    criticality: Optional[int]
    windows: Optional[list[int]]


@dataclass
class Plan:
    day: int
    slots: int
    upgrades: list[dict[str, str]]


@dataclass
class Yank:
    ecosystem: str
    package: str
    version: str
    day: int


@dataclass
class Freeze:
    deployment_id: str
    from_day: int
    until: int
    day: int


@dataclass
class IdempotencyRecord:
    key: str
    caller: str
    path: str
    body_hash: str
    response_status: int
    response_body: dict


def version_in_range(version: str, r: dict[str, Optional[str]], ecosystem: str = "plain") -> bool:
    """Check if a version is inside a range."""
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and version_compare(version, intro, ecosystem) < 0:
        return False
    if fixed is not None and version_compare(version, fixed, ecosystem) >= 0:
        return False
    return True


def version_in_any_range(
    version: str, ranges: list[dict[str, Optional[str]]], ecosystem: str = "plain"
) -> bool:
    """Check if a version is inside any of the ranges."""
    return any(version_in_range(version, r, ecosystem) for r in ranges)


def compute_fix_by(opened_day: int, severity: int) -> int:
    """Compute fix-by day based on severity."""
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def compute_weight(criticality: int, severity: int, exploited: bool, overdue: bool) -> int:
    """Compute exposure weight."""
    weight = criticality * severity
    if exploited:
        weight *= 10
    if overdue:
        weight *= 5
    return weight
