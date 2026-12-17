# Run Instructions for Stage 1

## Build

```bash
docker build -t exposure-stage1 .
```

## Run

```bash
docker run -d \
  --name exposure \
  -p 8080:8080 \
  -e PORT=8080 \
  exposure-stage1
```

The service listens on `$PORT` (default `8080`) and is available at `http://localhost:8080`.

## Health Check

```bash
curl http://localhost:8080/health
```

Returns `200 OK` once the service is ready.

## Notes

- Runs as non-root user `appuser`.
- Self-contained image; requires no outbound network access at runtime.
- State (teams, deployments, releases, advisories, scans, changes, exposures, plans, tokens, retired tokens, highest accepted day, and idempotency records) is persisted atomically on disk in `/app/data/exposure.db` using SQLite (`WAL` mode with `synchronous=FULL`) so committed responses survive container restarts and unexpected termination (`SIGKILL`).
- Set `EXPOSURE_DATA_DIR` or `EXPOSURE_DB_PATH` to override the database location.
