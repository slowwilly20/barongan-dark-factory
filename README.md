# Dark Factory — Barongan

Team: Barongan (solo, slowwilly20). Track: Exposure.

A multi-seat agent factory in Band Desktop that plans, builds, hands off with
evidence, and independently checks its own work. A human dispatches one stage
task at a time; inside a run there is no human steering of the solution.

## Result

All four stages completed. Final revision
`433bd03ef463bcba5eca083ef4f88739aa7c4936`.

Official harness, host mode, against an archive of that exact revision:
stage 1 pass 8/8, stage 2 pass 12/12, stage 3 pass 6/6, stage 4 pass 6/6,
highest contiguous stage 4. The stage-4 service also builds and serves from a
clean container following its `RUN.md` (health and dashboard return 200).

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | Seats, design choices, costs, failure handling, disclosures |
| `mandates/` | One generic mandate per seat, named after the seat |
| `room.json` | Full Band room download for the submitted run, unchanged |
| `usage.json` | Token usage per model (Codex/Claude logs; other seats in FACTORY.md) |
| `stage-1/` … `stage-4/` | One complete, self-contained service per stage, each with its own `Dockerfile`, `RUN.md`, and source, copied forward and extended |

Each stage folder runs on its own: follow its `RUN.md`.
