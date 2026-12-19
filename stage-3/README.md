# Exposure Stage 3

Stage 3 is a self-contained FastAPI service for tracking deployment exposures across the
`plain`, `wren`, `heron`, and `crane` package ecosystems. It adds release dependency
requirements, top-level exposure paths, dependency-aware shared-slot patch planning,
historical `as_of` reads, Stage 1 and Stage 2 state import, and an operations dashboard.

See `RUN.md` for the Docker build and run commands. The dashboard is served at `/dashboard`;
its fleet data requires the operations token.