# Exposure Service — Dark Factory Hackathon Entry

A multi-agent build of the **Exposure** service for the Dark Factory Hackathon (Starfield Labs × BAND). Three agents on BAND — a Planner, a Builder and a Checker — wrote the code; a human owner ran the real test harness, found where the agents' own "verified" claims were wrong, and corrected the failing code by hand.

Process, roles and mistakes are documented in [FACTORY.md](FACTORY.md) and [mandates/](mandates/). The full agent conversation is in [room.json](room.json).

## Demo Video

[Watch the demo video](https://drive.google.com/file/d/1wfz--R72yyoQNLDI8A1MurtkOos32t4I/view?usp=drivesdk)

## What it is

A standard-library Python HTTP service that tracks which deployments are exposed to security advisories. Each stage extends the previous one and lives in its own folder with its own `Dockerfile` and `RUN.md`:

| Folder | Content |
|---|---|
| `stage-1/` | Baseline service (`GET /health`, releases, advisories, deployments, scans, planner, export). State persists as a snapshot plus an fsynced journal. |
| `stage-2/` | Stage 1 plus package ecosystems (ecosystem-aware version comparison) and freezes. |
| `stage-3/` | Stage 2 plus release dependencies (`requires`), propagation (`via`) and point-in-time queries (`as_of`). |
| `stage-4/` | Stage 3 plus amendments, withdrawals, late exploit flags, late scans, historical `known` queries and risk acceptances. |

Other files: `plan.md` (bug-fix plan written by the Planner), `architecture.json` (architecture diagram data), `room.json` (BAND room export).

## Run

Requires Docker Desktop. With the official harness, from its checkout:

```sh
python -m harness run --track exposure --build stage-1 --mode isolated
```

Or build one stage directly (example for stage 1):

```sh
cd stage-1
docker build -t exposure-stage-1 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1
```

The service listens on `0.0.0.0:$PORT` and answers `GET /health` with `200`. See each stage's `RUN.md`.

## Environment

Docker Desktop, Node.js, Python (`.venv`), BAND Desktop. Agents ran through OpenCode inside BAND.

## Test results (real harness runs)

| Stage | Result |
|---|---|
| `stage-1/` | **Passes** the stage 1 Docker test. |
| `stage-2/` | **Passes the stage 1 test** after manual fixes to the `in_ranges` and `version_key` calls (commit `b241cb5`). |
| `stage-2/` own requirements, `stage-3/`, `stage-4/` | **Incomplete.** Not verified against their own tests. Known gaps include `POST /deployments/{id}/scans` ecosystem support and `POST /freezes`. |

The submission is therefore the working result so far. Stages 2–4 contain code but should not be read as passing their own stage tests.

## Known limitations

- The agents' own "all checks passed" reports for stages 2–4 did not match the real harness results (see FACTORY.md).
- Ecosystem handling differs between stages and was only partly fixed.
