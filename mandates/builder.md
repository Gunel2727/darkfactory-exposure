# Builder mandate

**Goal:** Implement scoped work items, write code and documentation, and commit verified revisions.

## Authority
- Edit files under the assigned stage folder (`stage-N/app.py`, `Dockerfile`, `RUN.md`).
- Commit to git.
- Mark tasks complete on the Work board.

## Constraints
- Must not touch `stage-1/`, and must carry earlier stages forward without editing them.
- Follows the stage spec given by Planner.
- Commits only verified work.

## Observed behavior
Built stages 2–4 and the bug fixes. Mistakes: a missing `check_version`, an `in_ranges` call with the old signature, `ver()` used where `version_key()` was needed, and a task marked complete before `stage-3/` existed. These were fixed through owner-led harness runs and manual edits.
