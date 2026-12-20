# Factory

A dark factory in Band Desktop: seats that plan, build, hand off with
evidence, and independently reject bad work. The human input per stage is one
dispatch (task plus specification). Seats resolve ambiguity in the room,
commit revisions, and a different seat verifies each exact revision from a
clean build before the Lead closes the stage. Autonomy qualification: one
planned dispatch per stage, plus duplicate dispatches after an operator
connection drop; the operator executed one stage-3 merge over SSH without
changing code. See Disclosures.

## Seats (as they actually ran)

| Seat | Role | Harness / model | Notes |
|---|---|---|---|
| dark-lead | Lead | OpenCode free tier (DeepSeek V4.1 Flash / Kilo Nemotron), later Antigravity (Gemini, ledre40) | Planning, delegation, final report; does not implement |
| dark-author | Author (early) | OpenCode free tier | Replaced after provider limits |
| express-reviewer | Author (stage 1 rescue) | Gemini / Antigravity | Entered after two provider rate limits; produced stage-1 commits |
| junie-author | Author (stages 2-4) | Junie | Built stages 2-4; independent recheck of the final stage-4 fix |
| codex | Reviewer | Codex (ChatGPT Plus) | Independent verdicts; author of the final stage-4 harness fix in a disclosed role swap |

Mandates are generic: how a seat works, what it owns, how it hands off, when
it rejects — nothing track-specific. The same mandates can be pointed at a
different problem.

## Design choices and costs

- **Reviewer on a different harness/model family than the Author**, so
  verification is not the same system grading its own habits. Cost: handoffs
  must carry the complete task and specification.
- **Lead does not implement.** One seat produces no code; that tax buys an
  owner of "done" who never judges their own work.
- **Free-tier seats where volume is high, strongest checker last.** Spend was
  near zero beyond an existing ChatGPT Plus subscription. Cost: repeated
  provider rate limits (OpenCode DeepSeek and Kilo both returned 429s), seats
  had to be swapped mid-run, and wall-clock time stretched across days.
- **Verdicts bind to one exact committed revision**, checked from a clean
  tree/container. Any later commit voids acceptance.
- **Failure is recorded, not hidden.** Rejections, limits, role swaps and
  process deviations stay in the room log and in this file.

## What it caught

- Stage 1: two independent REJECTs in the first rerun (five, then three new
  HTTP findings); the clean rerun also needed fixes before PASS, including a
  health-endpoint response-shape fix found by the official harness.
- Stage 3: reviewer CHANGES REQUIRED twice on timeouts (dependency bundle
  3.1s, historical replay 1.2-1.4s, then a ~4s search) before ACCEPT at
  23-24 ms planner regression.
- Stage 4: REQUEST CHANGES (restart after withdrawn advisory, historical
  summary over budget, validation), then two official-harness failures
  (5/6) fixed through the room in two rounds — the second with a disclosed
  role swap (Codex authored, Junie rechecked) — ending stage 1: 8/8, stage 2: 12/12, stage 3: 6/6, stage 4: 6/6
  (32/32 total, highest contiguous stage 4). Raw official harness reports:
  `harness-report-archive-433bd03.json` (archive of the final revision) and
  `harness-report-fresh-clone-76a0887.json` (fresh clone of the submission
  package commit).

## Disclosures

- Junie opened forbidden old test files (`stage-2/tests/`, later
  `test_spec.py`) against its mandate and disclosed it in the room
  (18 Dec 05:54, 06:04, 06:21, 09:58 WIB); the Lead recorded the process
  deviation. No edits were claimed.
- Harness test data was not shared with the room when a seat asked for the
  fixture; fixes were reproduced from the specification.
- One stage-3 merge was executed physically by the operator over SSH on the
  human's instruction and recorded openly in the room; no code changed and
  the accepted revision stayed intact.
- Duplicate tasks/dispatches from an operator connection drop are recorded
  in the room as-is.

## Reproduce a run

1. Create the seats in Band Desktop with the mandates in `mandates/`.
2. Fresh room, fresh result repository, empty agent memory.
3. Dispatch one stage task (task + full specification + absolute repo path).
4. Stay silent: seats hand off by @handle with the full specification,
   commit, review independently, and the Lead reports.
5. Only after the Lead's final report: build via the stage `RUN.md`, run the
   official harness against the exact accepted revision, download
   `room.json`, generate `usage.json`, run `harness check`.
