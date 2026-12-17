"""Data models and validation for the Exposure service."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# --- Validation patterns ---
# Use \A...\Z and [0-9] to avoid trailing-newline $ matches and Unicode digits.
PACKAGE_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")
VERSION_RE = re.compile(r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")


def validate_package_name(v: str) -> str:
    if not isinstance(v, str) or not PACKAGE_NAME_RE.match(v):
        raise ValueError("invalid package name")
    return v


def validate_id(v: str) -> str:
    if not isinstance(v, str) or not ID_RE.match(v):
        raise ValueError("invalid id")
    return v


def validate_version(v: str) -> str:
    if not isinstance(v, str) or not VERSION_RE.match(v):
        raise ValueError("invalid version")
    return v


def validate_idempotency_key(v: str) -> str:
    if not isinstance(v, str) or not (1 <= len(v) <= 200):
        raise ValueError("invalid idempotency key")
    return v


@lru_cache(maxsize=16384)
def parse_version(v: str) -> tuple[int, int, int]:
    """Parse version string into comparable tuple."""
    major, minor, patch = v.split(".")
    return (int(major), int(minor), int(patch))


def version_compare(v1: str, v2: str) -> int:
    """Compare two versions. Returns -1, 0, or 1."""
    p1 = parse_version(v1)
    p2 = parse_version(v2)
    if p1 < p2:
        return -1
    if p1 > p2:
        return 1
    return 0


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


# --- Request/Response Models ---


class ReleaseRequest(StrictModel):
    package: str
    version: str
    day: int = Field(..., ge=0)

    @field_validator("package")
    @classmethod
    def _val_package(cls, v: str) -> str:
        return validate_package_name(v)

    @field_validator("version")
    @classmethod
    def _val_version(cls, v: str) -> str:
        return validate_version(v)


class RangeModel(StrictModel):
    introduced: Optional[str]
    fixed: Optional[str]

    @field_validator("introduced", "fixed")
    @classmethod
    def _val_version_opt(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return validate_version(v)
        return v

    @model_validator(mode="after")
    def _check_order(self) -> "RangeModel":
        if self.introduced is not None and self.fixed is not None:
            if version_compare(self.introduced, self.fixed) >= 0:
                raise ValueError("introduced must be older than fixed")
        return self


class AdvisoryRequest(StrictModel):
    advisory_id: str
    package: str
    ranges: list[RangeModel] = Field(..., min_length=1, max_length=10)
    severity: int = Field(..., ge=0, le=100)
    likelihood: int = Field(..., ge=0, le=1000)
    day: int = Field(..., ge=0)

    @field_validator("advisory_id")
    @classmethod
    def _val_advisory_id(cls, v: str) -> str:
        return validate_id(v)

    @field_validator("package")
    @classmethod
    def _val_package(cls, v: str) -> str:
        return validate_package_name(v)


class ExploitedRequest(StrictModel):
    day: int = Field(..., ge=0)


class ScanPackageItem(StrictModel):
    package: str
    version: str

    @field_validator("package")
    @classmethod
    def _val_package(cls, v: str) -> str:
        return validate_package_name(v)

    @field_validator("version")
    @classmethod
    def _val_version(cls, v: str) -> str:
        return validate_version(v)


class ScanRequest(StrictModel):
    day: int = Field(..., ge=0)
    packages: list[ScanPackageItem]

    @field_validator("packages")
    @classmethod
    def _val_packages(cls, v: list[ScanPackageItem]) -> list[ScanPackageItem]:
        seen: set[str] = set()
        for pkg in v:
            if pkg.package in seen:
                raise ValueError("duplicate package in scan")
            seen.add(pkg.package)
        return v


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


@dataclass
class Advisory:
    advisory_id: str
    package: str
    ranges: list[dict[str, Optional[str]]]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None


@dataclass
class OpenExposure:
    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int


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
class IdempotencyRecord:
    key: str
    caller: str
    path: str
    body_hash: str
    response_status: int
    response_body: dict


def version_in_range(version: str, r: dict[str, Optional[str]]) -> bool:
    """Check if a version is inside a range."""
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and version_compare(version, intro) < 0:
        return False
    if fixed is not None and version_compare(version, fixed) >= 0:
        return False
    return True


def version_in_any_range(version: str, ranges: list[dict[str, Optional[str]]]) -> bool:
    """Check if a version is inside any of the ranges."""
    return any(version_in_range(version, r) for r in ranges)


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
