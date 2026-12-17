# Exposure Stage 2

Stage 2 is a self-contained FastAPI service for tracking deployment exposures across the
`plain`, `wren`, `heron`, and `crane` package ecosystems. It adds ecosystem-specific version
ordering, yanked releases, deployment freezes, shared-slot patch planning, Stage 1 state
import, and an operations dashboard.

See `RUN.md` for the Docker build and run commands. The dashboard is served at `/dashboard`;
its fleet data requires the operations token.