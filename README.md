# MeshVPN Admin API

This is the general-purpose MeshVPN control API. It is built on Laravel for Go
(v0.4.0) and exposes JSON endpoints under `/api/v1`. The admin UI is one of its
clients; other operator tools, automation and agents can use the same API.

The contract is described in [`api/openapi.yaml`](api/openapi.yaml). The
OpenAPI document is a stub: it lists the existing routes with a one-line
description each and will grow with the API.

## Local development

1. Copy `.env.example` to `.env` and fill in real values. The example uses the
   documentation host `db.example.invalid`; never commit a `.env` file.
2. Copy `go.work.example` to `go.work` (git-ignored) and point the `replace`
   directives to your local MeshVPN `core` and `spec` checkouts.
3. Run `go build ./...` and the tests of the packages you touched.

## Layout

- `routes/` — route registry (`/api/v1` and bare utility routes).
- `handlers/` — HTTP handlers.
- `internal/domain/` — plain-Go auth, authz, audit, fleet, realtime and signing logic.
- `internal/adapter/` — framework adapters (database, HTTP, broadcasting).
- `database/migrations/` — portable migrations.
