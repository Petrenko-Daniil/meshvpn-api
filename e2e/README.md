# Live E2E Harness

End-to-end verification suite that builds `meshd`, `meshctl`, `admin-api`, and
the Admin UI bundle, starts a disposable local authority and SQLite-backed API
on `127.0.0.1`, and drives real user flows in headless Chromium via CDP while
cross-checking state against the HTTP API and `meshctl status`.

## Prerequisites

- Sibling `../server` and `../core` checkouts (or `SERVER_DIR` / `CORE_DIR` overrides)
- An Admin UI checkout with dependencies installed (`npm ci`), passed via `ADMIN_UI_DIR`
- Go toolchain, Python 3 with `websockets`, and `chromium` (or `CHROMIUM_BIN`)

## Usage

```sh
ADMIN_UI_DIR=/path/to/meshvpn-admin-ui ./e2e/run.sh
```

### Optional environment variables

- `E2E_WORK_DIR`: directory for built binaries, runtime state, logs, and screenshots (default: `<repo>/.e2e-work`, gitignored)
- `GOWORK`: Go workspace file or `off` (default: `../go.work` if present, otherwise `off`; `admin-api` falls back to `off` if the API directory is outside `go.work`)
- `SERVER_DIR`, `CORE_DIR`: overrides for the `server` and `core` checkouts
- `CHROMIUM_BIN`: path to the Chromium executable
- `BUILD_LOCK_FILE`: lockfile path passed to `flock` during builds (default: `<E2E_WORK_DIR>/build.lock`)
