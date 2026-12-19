# Run Instructions for Stage 4

## Build

```bash
docker build --target test -t exposure-stage4-test .
docker build --target runtime -t exposure-stage4 .
```

## Run

```bash
docker run -d \
  --name exposure-stage4 \
  -p 8080:8080 \
  -e PORT=8080 \
  -v exposure-stage4-data:/app/data \
  exposure-stage4
```

The service listens on `$PORT` (default `8080`) and is available at `http://localhost:8080`.

## Health Check

```bash
curl http://localhost:8080/health
```

Returns `200 OK` once the service is ready.

## Dashboard

Open `http://localhost:8080/dashboard` and enter the ops token to view the summary and
the first 50 open exposures. The page and its assets are served by this image.

## Notes

- Runs as non-root user `appuser`.
- Self-contained image; requires no outbound network access at runtime.
- Advisory revisions, withdrawals, late scans and exploit flags, accepted-risk records, request-order markers, and prior service state are retained in the versioned export and SQLite event history.
- State (teams, deployments, ecosystem-specific releases and requirements, advisory revisions, scans, changes, exposures, history anchor, temporal events, acceptances, plans, yanks, freezes, tokens, retired tokens, highest accepted day, and idempotency records) is persisted atomically on disk in `/app/data/exposure.db` using SQLite (`WAL` mode with `synchronous=FULL`) so committed responses survive container restarts and unexpected termination (`SIGKILL`).
- Set `EXPOSURE_DATA_DIR` or `EXPOSURE_DB_PATH` to override the database location.

## Stage 4 API additions

- `POST /advisories/{advisory_id}/amendments` and `POST /advisories/{advisory_id}/withdrawal` revise feed data over time.
- `POST /advisories/{advisory_id}/exploited` accepts an optional historical `since` day.
- `GET /exposures` and `GET /summary` support `as_of` and `known` historical reads.
- `POST /acceptances` records time-bounded accepted risk for a team's own deployment or for ops.
- `POST /_test/import` accepts Stage 1, Stage 2, and Stage 3 exports.
