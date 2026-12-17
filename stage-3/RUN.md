# Exposure — Stage 3

Standard-library Python HTTP service. No runtime network access is required.

## Build and run

From the `stage-3/` folder:

```sh
docker build -t exposure-stage-3 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-3
```

The service listens on `0.0.0.0:$PORT` and answers `GET /health` with `200`.
State is stored under `DATA_DIR` (`/app/data` by default) as a snapshot plus an
fsynced journal, so it survives a container restart, including SIGKILL.
