# MeshVPN Admin API

This is the general-purpose MeshVPN control API. It is built on Laravel for Go
(v0.4.0) and exposes JSON endpoints under `/api/v1`. The admin UI is one of its
clients; other operator tools, automation and agents can use the same API.

The contract is described in [`api/openapi.yaml`](api/openapi.yaml). The
OpenAPI document is a stub: it lists the existing routes with a one-line
description each and will grow with the API.

## Local development

Run `make check` from `api/` in an umbrella checkout with the `api/`, `core/`,
and `spec/` submodules initialized. It builds, vets, and tests the API with
Go 1.27.5. The Makefile defaults to `GOWORK=off`, and `go.mod` resolves `core`
and `spec` from the sibling directories. Direct Go commands from `api/` can
also use the umbrella's `go.work` when its submodules are initialized.

For running the API, copy `.env.example` to `.env` and fill in real values. The
example uses the documentation host `db.example.invalid`. Never commit `.env`.

## Access hardening

**Session keys.** Set a stable `APP_KEY` on all API instances. Without it,
tokens are local to the issuing process and expire on restart. When upgrading
from unsigned tokens, expect a one-time login and browser cookie refresh.
During rotation, list old keys in `APP_PREVIOUS_KEYS` only for as long as
existing sessions and browser cookies should remain valid.

**Known browsers.** A successful login sets a long-lived, HttpOnly cookie; only
its hash is stored, at most 10 per operator. A browser that presents it has its
own login rate limit, so strangers guessing a handle — even behind the same NAT
or IPv6 `/64` — cannot lock the operator out. It never replaces the password,
the block list still applies, and each cookie carries a server MAC with its own
strict per-cookie rate limit. Logout clears the cookie and revokes the
presented browser record if it belongs to the operator. Changing an operator's password or running
`operator:disable --handle=<handle>` revokes all of that operator's known
browsers and sessions. `operator:password --handle=<handle>` changes the
password; it reads the current and new passwords from a prompt or from standard
input (current line, then new line, with `--password-stdin`), never from
arguments.

The cookie is `SameSite=Strict`, `Secure` and `HttpOnly`, and the API never
allows credentialed CORS. A web UI on **another origin** (including another
subdomain or port) therefore neither stores nor sends it: login still works,
but that operator has no protection from a stranger-induced lockout, and each
login adds an unused record that can push older real browsers out of the limit
of 10. To get the protection, serve the UI and the API from the same origin,
for example with a reverse proxy that routes `/api/` to this service. The
cookie settings are deliberately not relaxed.

**Secret path prefix (optional).** `ACCESS_PATH_PREFIX=/q7f3k9` serves the whole
API, including `/up`, only under that prefix; every other request gets a plain
404. Point health checks and clients at the prefixed URL (for the web UI, set
`VITE_API_BASE_URL` to end in `/q7f3k9/api/v1`). Leave it empty to disable.
The prefix only hides the service and is not a substitute for authentication.
Reverse proxies must not strip it. Proxy access logs will contain it.

The prefix also covers `reverb:start`: WebSocket clients connect to
`<prefix>/app/<key>` (in Laravel Echo, set `wsPath` to the prefix), with
`REVERB_SERVER_PATH`, if set, after the prefix. Run both processes with the same
`ACCESS_PATH_PREFIX`: the API then publishes events to the prefixed URL itself,
immediately rather than through the queue.

**Trusted reverse proxies (optional).** `TRUSTED_PROXIES` accepts a
comma-separated list of proxy IPs or CIDR ranges (`*` is rejected) whose
`X-Forwarded-For` and `X-Forwarded-Proto` headers are trusted for client IP
resolution (rate limits, blocklists, audit logs) and scheme detection; leave it
empty (default) to trust no proxies.

## Importing a delegated signer key

Signed control-plane mutations (seat leases under
`/api/v1/networks/{networkId}/resources/{resourceId}/seats` and users/devices
under `/api/v1/networks/{networkId}/users` and `.../devices`) require a 32-byte
master key in `SIGNER_MASTER_KEY` (64 hex chars or `base64:<32-byte key>`) and
an encrypted delegated signer key in `network_signers`. When either is absent or
invalid, mutations fail closed with HTTP 503.

1. Set `SIGNER_MASTER_KEY` in the runtime environment or `.env` (never commit it).
2. Pipe the 32-byte Ed25519 seed (64 hex chars) of an active delegated `service`
   or `admin` key into `signer:import` (never a `root` or `recovery` key, never
   any key carrying `chain:*`, and never a `service` key carrying `users:write`;
   hosted `service` keys use `res:lease` and `users:create` per ADR-0041, while
   delegated non-root `admin` keys may also hold `users:write`):

```sh
install -m 0600 /dev/null peers.json
# Write [{"url":"https://auth.example.invalid:8443/<secret-path>","sign_key":"<64-hex-ed25519-pub>","enabled":true,"priority":0}] to peers.json
printf '%s\n' "$DELEGATED_KEY_SEED_HEX" | go run . signer:import \
  --network 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --role service \
  --peers-file peers.json \
  --key-stdin
```

`signer:import` verifies the key against the pinned authority's trust chain
before sealing it with AES-256-GCM (bound to `network_id` and `key_id`) and
storing it in `network_signers`.

## Seat reservations and POST retries

The server checks outstanding seat reservations every 15 seconds. The tick
reports retained rows by numeric reservation ID. Inspect only the operational
fields when investigating a report.

```sql
SELECT id, action, state, created_at, updated_at
FROM seat_lease_reservations
ORDER BY id
```

- `pending` may be a live request. After one minute the tick reports missing
  metadata, including interruptions before the submit result was saved.
- `legacy` marks rows created before migration 18. Their action is unknown.
- `ambiguous` holds a signed operation hash. The service can resend matching
  pending bytes and checks the evaluated oplog before committing locally.
  A revoke must hide the original issuance in the verified state.

### Recover a stuck signer

A single peer rejection cannot rule out delivery to another peer. Inspect the
local pending operation without changing state or contacting any peer.

```sh
go run . signer:recover --network "$NETWORK_ID"
```

Check the displayed operation ID, author, sequence and entity against the
authorities. Prefer normal retries of identical bytes. If delivery cannot
resume, pause writers and reconciliation on all API instances, check that
the next incarnation is unused for this key, and repeat inspection. To stop
retries permanently, supply the full displayed hash and your active network
owner handle. Console access is privileged. The handle attributes the audit
entry and does not authenticate the shell user.

```sh
go run . signer:recover --network "$NETWORK_ID" --retire \
  --expect-op "$OP_HASH" --operator "$OPERATOR_HANDLE"
```

The command checks the pending bytes, signer cursor and matching seat
reservation, then atomically logs `signer.incarnation_retired` and starts
the next incarnation at sequence zero. Resume writers after success. The
first write checks the authority cursor as usual. If the key is expired,
rotate it with `signer:import --rotate` before resuming.

The old operation can still take effect. Retirement discards the local retry
bytes and preserves reservations and unresolved HTTP claims. The affected
seat stays blocked unless reconciliation verifies the original outcome.
Never free it based on age, missing peer responses or an empty signer slot.

### Retrying a POST

User, device and seat creation support `Idempotency-Key`. A completed reply
can be replayed for 24 hours from the claim. Validation errors and confirmed
pre-submit failures release the key after any reservation is released. An
interruption or uncertain outcome leaves an unresolved claim. Reuse then
returns HTTP 409 even after 24 hours. Verify the original effect before
submitting a fresh key. An `Idempotency-Status: unresolved` response means
claim cleanup or replay persistence failed. Preserve any returned entity ID.
Only use this middleware on endpoints whose response bodies can safely be
stored in the database.

## Fleet monitoring

The fleet service polls configured network authorities via `GET /v1/health` over
pinned TLS 1.3 mTLS (`authorityclient.Client.HealthAll` via `fleet.ReportSource`)
and tracks data freshness in `servers` using an injectable UTC clock:

- **Freshness states:** `never_reported`, `fresh`, `stale`, and
  `confirmed_down`. When contact is lost, the last known node status and
  authority metadata are preserved and marked `stale: true` with `staleSince`
  and `lastContactAt` populated.
- **Configuration:** `FLEET_STALE_AFTER` (default `90s`), `FLEET_DOWN_AFTER`
  (default `5m`), and `FLEET_DOWN_FAILURES` (default `3`). Periodic ticks
  (`fleet-poll-health` and `fleet-sweep-stale`) run inside the API server
  process.
- **Summary endpoint:** `GET /api/v1/networks/{networkId}/fleet/summary`
  (permission `servers:read`, returning 404 on foreign networks) reports status
  counts, reporting coverage, authority `chainHead`/`opsDigest` convergence or
  divergence, and explicit `"unavailable"` traffic status (with `null` rates)
  until node-to-authority reporting (ADR-0038) is accepted.
- **Realtime events:** transitions (including timer-driven transitions to
  `stale` and authority digest status changes) publish `fleet.server.stale`,
  `fleet.server.status_changed`, and `fleet.authority.digest_changed` on the
  private `networks.<networkId>` channel via `realtime.Publisher` / Reverb.
- **Multi-replica limitation:** `fleet-poll-health` and `fleet-sweep-stale`
  run as in-process periodic ticks without distributed leader election or
  cross-replica deduplication. Running multiple API server replicas concurrently
  causes redundant authority polls, transaction contention on `networks` /
  `servers`, and duplicate realtime events (`fleet.server.stale`,
  `fleet.server.status_changed`, `fleet.authority.digest_changed`). Run ticks on
  a single designated instance when deploying multiple replicas.

## Layout

- `routes/` — route registry (`/api/v1` and bare utility routes).
- `handlers/` — HTTP handlers.
- `internal/domain/` — plain-Go auth, authz, audit, fleet, realtime and signing logic.
- `internal/adapter/` — framework adapters (database, HTTP, broadcasting).
- `database/migrations/` — portable migrations.
