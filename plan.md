# Implementation Plan — Exposure Service Bug Fixes

## Objectives
1. Fix the 3 specified bugs across `stage-2/`, `stage-3/`, and `stage-4/` as instructed by the owner:
   - 1) `stage-2/app.py` POST `/advisories` 500 error.
   - 2) `stage-3/app.py` missing requirements (ecosystem rejection, freezes 404, ecosystem-scoped canonical version comparison).
   - 3) `stage-4/app.py` POST `/advisories` 422 rejection.
2. Keep `stage-1/` completely untouched.
3. Commit all fixes and verify implementation.

## Steps
1. Investigate and fix `stage-2/app.py` POST `/advisories` 500 error.
2. Investigate and fix `stage-3/app.py` requirements issues.
3. Investigate and fix `stage-4/app.py` POST `/advisories` 422 rejection.
4. Run integration checks/tests across stages and commit the changes.
