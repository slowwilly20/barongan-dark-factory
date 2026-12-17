"""Main FastAPI application for the Exposure service."""
from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from .models import (
    AdvisoryRequest,
    ChangeRequest,
    ExploitedRequest,
    PlanRequest,
    ReleaseRequest,
    ResetRequest,
    ScanRequest,
    TokenRequest,
    validate_id,
    validate_idempotency_key,
)
from .storage import Storage

storage = Storage()


class APIError(Exception):
    def __init__(self, code: str, message: str, status_code: int):
        self.code = code
        self.message = message
        self.status_code = status_code


def raise_error(code: str, message: str, status_code: int):
    raise APIError(code=code, message=message, status_code=status_code)


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    storage.close()


app = FastAPI(title="Exposure Service", lifespan=lifespan)


@app.exception_handler(APIError)
async def api_error_handler(request: Request, exc: APIError):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={"error": {"code": "validation_failed", "message": str(exc)}},
    )


@app.exception_handler(ValidationError)
async def pydantic_validation_error_handler(request: Request, exc: ValidationError):
    return JSONResponse(
        status_code=422,
        content={"error": {"code": "validation_failed", "message": str(exc)}},
    )


# --- Helpers enforcing §4 check order ---


def get_caller(authorization: Optional[str]) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise_error("unauthenticated", "missing or invalid Authorization header", 401)
    token = authorization[7:]
    if not token:
        raise_error("unauthenticated", "missing token", 401)
    caller = storage.get_caller(token)
    if not caller:
        raise_error("unauthenticated", "unknown token", 401)
    return caller


def require_role(caller: str, allowed: tuple[str, ...]) -> None:
    if caller not in allowed:
        raise_error("forbidden", "token not allowed for this endpoint", 403)


def validate_path_id(value: str) -> str:
    try:
        return validate_id(value)
    except ValueError:
        raise_error("validation_failed", "invalid id in path", 422)
    return value


async def parse_json_object(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw:
        raise_error("validation_failed", "empty request body", 422)
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise_error("validation_failed", "invalid JSON body", 422)
    if not isinstance(body, dict):
        raise_error("validation_failed", "request body must be a JSON object", 422)
    return body


def get_idempotency_key(request: Request) -> str:
    key = request.headers.get("Idempotency-Key")
    if key is None:
        raise_error("validation_failed", "missing Idempotency-Key", 422)
    try:
        return validate_idempotency_key(key)
    except ValueError:
        raise_error("validation_failed", "invalid Idempotency-Key", 422)
    return key


def run_idempotent(fn, *args):
    try:
        return fn(*args)
    except ValueError as e:
        if str(e) == "idempotency_key_reuse":
            raise_error("idempotency_key_reuse", "idempotency key reused with different request", 409)
        raise


# --- Routes ---


@app.get("/health")
async def health():
    return Response(status_code=200)


@app.post("/tokens", status_code=200)
async def rotate_token(request: Request, authorization: Optional[str] = Header(None)):
    caller = get_caller(authorization)
    require_role(caller, ("ops",))

    body = await parse_json_object(request)
    try:
        req = TokenRequest(**body)
    except ValidationError as e:
        raise_error("validation_failed", str(e), 422)

    key = get_idempotency_key(request)
    status_code, resp_body = run_idempotent(
        storage.op_rotate_token,
        caller,
        key,
        "/tokens",
        body,
        req.day,
        req.token,
        req.team_id,
        req.role,
    )
    return JSONResponse(status_code=status_code, content=resp_body)


@app.post("/releases", status_code=201)
async def create_release(request: Request, authorization: Optional[str] = Header(None)):
    caller = get_caller(authorization)
    require_role(caller, ("feed",))

    body = await parse_json_object(request)
    try:
        req = ReleaseRequest(**body)
    except ValidationError as e:
        raise_error("validation_failed", str(e), 422)

    key = get_idempotency_key(request)
    status_code, resp_body = run_idempotent(
        storage.op_create_release,
        caller,
        key,
        "/releases",
        body,
        req.package,
        req.version,
        req.day,
    )
    return JSONResponse(status_code=status_code, content=resp_body)


@app.post("/advisories", status_code=201)
async def create_advisory(request: Request, authorization: Optional[str] = Header(None)):
    caller = get_caller(authorization)
    require_role(caller, ("feed",))

    body = await parse_json_object(request)
    try:
        req = AdvisoryRequest(**body)
    except ValidationError as e:
        raise_error("validation_failed", str(e), 422)

    key = get_idempotency_key(request)
    ranges = [{"introduced": r.introduced, "fixed": r.fixed} for r in req.ranges]
    status_code, resp_body = run_idempotent(
        storage.op_create_advisory,
        caller,
        key,
        "/advisories",
        body,
        req.advisory_id,
        req.package,
        ranges,
        req.severity,
        req.likelihood,
        req.day,
    )
    return JSONResponse(status_code=status_code, content=resp_body)


@app.post("/advisories/{advisory_id}/exploited", status_code=200)
async def mark_exploited(
    advisory_id: str,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    caller = get_caller(authorization)
    require_role(caller, ("feed",))

    validate_path_id(advisory_id)
    if storage.get_advisory(advisory_id) is None:
        raise_error("not_found", "advisory not found", 404)

    body = await parse_json_object(request)
    try:
        req = ExploitedRequest(**body)
    except ValidationError as e:
        raise_error("validation_failed", str(e), 422)

    key = get_idempotency_key(request)
    status_code, resp_body = run_idempotent(
        storage.op_mark_exploited,
        caller,
        key,
        f"/advisories/{advisory_id}/exploited",
        body,
        advisory_id,
        req.day,
    )
    return JSONResponse(status_code=status_code, content=resp_body)


@app.get("/advisories/{advisory_id}", status_code=200)
async def get_advisory(advisory_id: str, authorization: Optional[str] = Header(None)):
    caller = get_caller(authorization)
    require_role(caller, ("ops",))

    validate_path_id(advisory_id)
    advisory = storage.get_advisory(advisory_id)
    if advisory is None:
        raise_error("not_found", "advisory not found", 404)

    return JSONResponse(
        status_code=200,
        content={
            "advisory": {
                "advisory_id": advisory.advisory_id,
                "package": advisory.package,
                "ranges": advisory.ranges,
                "severity": advisory.severity,
                "likelihood": advisory.likelihood,
                "published_day": advisory.published_day,
                "exploited_day": advisory.exploited_day,
            }
        },
    )


@app.post("/deployments/{deployment_id}/scans", status_code=200)
async def report_scan(
    deployment_id: str,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    caller = get_caller(authorization)
    require_role(caller, ("scanner",))

    validate_path_id(deployment_id)
    if storage.get_deployment(deployment_id) is None:
        raise_error("not_found", "deployment not found", 404)

    body = await parse_json_object(request)
    try:
        req = ScanRequest(**body)
    except ValidationError as e:
        raise_error("validation_failed", str(e), 422)

    key = get_idempotency_key(request)
    packages = [{"package": p.package, "version": p.version} for p in req.packages]
    status_code, resp_body = run_idempotent(
        storage.op_report_scan,
        caller,
        key,
        f"/deployments/{deployment_id}/scans",
        body,
        deployment_id,
        req.day,
        packages,
    )
    return JSONResponse(status_code=status_code, content=resp_body)


@app.get("/deployments/{deployment_id}", status_code=200)
async def get_deployment(deployment_id: str, authorization: Optional[str] = Header(None)):
    caller = get_caller(authorization)
    if caller in ("feed", "scanner"):
        raise_error("forbidden", "token not allowed for this endpoint", 403)

    validate_path_id(deployment_id)
    deployment = storage.get_deployment(deployment_id)
    if deployment is None:
        raise_error("not_found", "deployment not found", 404)

    if caller != "ops" and caller != deployment.team_id:
        raise_error("not_found", "deployment not found", 404)

    return JSONResponse(
        status_code=200,
        content={
            "deployment": {
                "deployment_id": deployment.deployment_id,
                "team_id": deployment.team_id,
                "criticality": deployment.criticality,
                "windows": list(deployment.windows),
                "packages": [dict(p) for p in deployment.packages],
                "last_scan_day": deployment.last_scan_day,
            }
        },
    )


@app.post("/deployments/{deployment_id}/changes", status_code=200)
async def change_deployment(
    deployment_id: str,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    caller = get_caller(authorization)
    require_role(caller, ("ops",))

    validate_path_id(deployment_id)
    if storage.get_deployment(deployment_id) is None:
        raise_error("not_found", "deployment not found", 404)

    body = await parse_json_object(request)
    try:
        req = ChangeRequest(**body)
    except ValidationError as e:
        raise_error("validation_failed", str(e), 422)

    key = get_idempotency_key(request)
    status_code, resp_body = run_idempotent(
        storage.op_change_deployment,
        caller,
        key,
        f"/deployments/{deployment_id}/changes",
        body,
        deployment_id,
        req.day,
        req.criticality,
        req.windows,
    )
    return JSONResponse(status_code=status_code, content=resp_body)


@app.post("/plans", status_code=201)
async def create_plan(request: Request, authorization: Optional[str] = Header(None)):
    caller = get_caller(authorization)
    require_role(caller, ("ops",))

    body = await parse_json_object(request)
    try:
        req = PlanRequest(**body)
    except ValidationError as e:
        raise_error("validation_failed", str(e), 422)

    key = get_idempotency_key(request)
    status_code, resp_body = run_idempotent(
        storage.op_create_plan,
        caller,
        key,
        "/plans",
        body,
        req.day,
        req.slots,
    )
    return JSONResponse(status_code=status_code, content=resp_body)


@app.get("/exposures", status_code=200)
async def get_exposures(
    authorization: Optional[str] = Header(None),
    deployment_id: Optional[str] = Query(None),
    limit: Optional[str] = Query(None),
    after: Optional[str] = Query(None),
):
    caller = get_caller(authorization)
    if caller in ("feed", "scanner"):
        raise_error("forbidden", "token not allowed for this endpoint", 403)

    if deployment_id is not None:
        validate_path_id(deployment_id)
        deployment = storage.get_deployment(deployment_id)
        if deployment is None:
            raise_error("not_found", "deployment not found", 404)
        if caller != "ops" and caller != deployment.team_id:
            raise_error("not_found", "deployment not found", 404)

    parsed_limit = 100
    if limit is not None:
        raw_lim = limit[1:] if limit.startswith("-") else limit
        if not (raw_lim.isascii() and raw_lim.isdigit()):
            raise_error("validation_failed", "invalid limit parameter", 422)
        parsed_limit = int(limit)
        if parsed_limit < 1 or parsed_limit > 500:
            raise_error("validation_failed", "limit out of range", 422)

    after_tuple: Optional[tuple[str, str]] = None
    if after is not None:
        parts = after.split("/")
        if len(parts) != 2:
            raise_error("validation_failed", "invalid after parameter", 422)
        try:
            after_tuple = (validate_id(parts[0]), validate_id(parts[1]))
        except ValueError:
            raise_error("validation_failed", "invalid after parameter", 422)

    team_id = None if caller == "ops" else caller
    exposures, has_more = storage.get_exposures(team_id, deployment_id, parsed_limit, after_tuple)
    return JSONResponse(
        status_code=200,
        content={"exposures": exposures, "has_more": has_more},
    )


@app.get("/summary", status_code=200)
async def get_summary(authorization: Optional[str] = Header(None)):
    caller = get_caller(authorization)
    require_role(caller, ("ops",))

    return JSONResponse(status_code=200, content=storage.compute_summary())


@app.post("/_test/reset", status_code=204)
async def test_reset(request: Request):
    body = await parse_json_object(request)
    try:
        req = ResetRequest(**body)
    except ValidationError as e:
        raise_error("validation_failed", str(e), 422)

    storage.reset(
        [{"team_id": t.team_id, "token": t.token} for t in req.teams],
        [
            {
                "deployment_id": d.deployment_id,
                "team_id": d.team_id,
                "criticality": d.criticality,
                "windows": d.windows,
            }
            for d in req.deployments
        ],
        req.feed_token,
        req.scanner_token,
        req.ops_token,
    )
    return Response(status_code=204)


@app.get("/_test/export", status_code=200)
async def test_export():
    return JSONResponse(status_code=200, content=storage.export_state())


@app.post("/_test/import", status_code=204)
async def test_import(request: Request):
    raw = await request.body()
    if not raw:
        raise_error("validation_failed", "empty import body", 422)
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise_error("validation_failed", "invalid JSON body", 422)
    try:
        storage.import_state(body)
    except ValueError as e:
        raise_error("validation_failed", str(e), 422)
    return Response(status_code=204)


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run(app, host="0.0.0.0", port=port)
