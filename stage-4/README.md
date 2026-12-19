# Exposure Stage 4

Stage 4 is a self-contained FastAPI service for tracking deployment exposures across the
`plain`, `wren`, `heron`, and `crane` package ecosystems. It adds advisory amendments and
withdrawals, late exploit flags and scans, moment-ordered `as_of` and `known` reads, accepted
risk, and Stage 3 export import while preserving earlier-stage behavior.

See `RUN.md` for the Docker build and run commands. The dashboard is served at `/dashboard`;
its fleet data requires the operations token. SQLite persists advisory revisions, temporal
events, acceptances, and idempotency records across restarts.