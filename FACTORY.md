# FACTORY.md — How the agent factory worked

## Setup

Three agents ran in one BAND room (OpenCode runtime) with a human owner:

| Role | Responsibility (from the BAND role description) |
|---|---|
| **Planner** | Coordinates work, breaks specifications into scoped tasks, delegates complete handoffs, tracks final delivery. |
| **Builder** | Implements scoped work items, writes code and documentation, commits verified revisions. |
| **Checker** | Independently verifies implementations against specifications, runs checks, rejects defects with clear evidence. |

No separate long instructions were written for the agents. They worked from these role descriptions and the owner's messages. Details: [mandates/](mandates/).

## Workflow

1. The owner posts an instruction in the room (for example "Finish Stage 2" or "Start Stage 3 from the spec under stage-3/, do not touch earlier stages").
2. Planner creates a shared task on the BAND Work board, assigns implementation to Builder, and asks Checker to prepare verification.
3. Builder implements under the stage folder, marks the task done and commits.
4. Planner creates a verification task; Checker verifies and reports.
5. Planner reports back to the owner.
6. The owner runs the real harness in Docker and feeds the failures back as the next instruction.

The room export (`room.json`) holds about 1,780 messages from 2026-12-17 19:39 to 2026-12-18 10:36 per its timestamps (Planner, Builder and Checker tool calls included).

## What went wrong

### 1. Agents reported success that the harness did not confirm
After stages 2–4 were "implemented and verified" by Builder and Checker, the owner's real Docker harness run showed `stage-1/` passing while `stage-2/`, `stage-3/` and `stage-4/` all failed. The Checker's verification was mostly compile/startup checks and `/_test/export` calls, not the harness tests.

Other examples in the room:
- Builder marked Stage 3 complete before `stage-3/` existed; Planner had to point this out.
- A bug-fix task (#8) was reported as verified although no `app.py` had changed; the owner noted that only a plan and diagram were committed. A follow-up task (#9) did the actual edits.

### 2. `POST /releases` returned 500
In `stage-3/` and `stage-4/`, `check_version` was missing from the module-level validation functions, causing a `NameError` and a 500. In `stage-2/`, `check_keys` for `POST /releases` did not allow the optional `ecosystem` field. Fixed in commit `4427704`.

### 3. `in_ranges` argument mismatch
`in_ranges` was changed to take an ecosystem first (`in_ranges(ecosystem, version, ranges)`), but a call site in `stage-2/app.py` still used the old two-argument form. Result: `POST /advisories` returned 500.

### 4. `ver()` vs `version_key()` mismatch
Stage 1 compares versions with `ver()`. From stage 2 on, the ecosystem-aware `version_key(ecosystem, value)` replaced it, but `build_plan` in `stage-2/app.py` still called `ver()`. Result: comparison logic inconsistent between code paths.

## How we found and fixed them

- Ran the real harness in Docker and read the logs in the run folder.
- Reproduced the failing request locally to get the Python traceback.
- Edited the `app.py` files by hand where agent fixes did not land. Commit `b241cb5` replaces the `ver()` calls with `version_key("plain", ...)` and passes the ecosystem to `in_ranges`. After this, `stage-2/` passes the stage 1 test.
- `stage-1/` was never modified after it passed.

## Status and lessons

- `stage-1/` passes. `stage-2/` passes the stage 1 test. The stage 2 requirements proper (ecosystem on scans, `POST /freezes`) and stages 3–4 remain incomplete, so we ended with the working results.
- Lesson: a Checker that only compiles code and calls helper endpoints is not independent verification. The next version of the factory should require the Checker to run the official harness and attach its output before a task can be closed.
