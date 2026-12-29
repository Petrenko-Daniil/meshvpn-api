# MeshVPN Admin API Production Deployment Guide

This directory contains the reproducible release builder, hardened systemd units, additive Caddy reverse proxy snippet, and operational runbook for deploying the MeshVPN Admin API alongside the pre-built Admin UI static bundle.

## 1. Non-Interference Policy (Mandatory)

Target hosts may already run other services, including **3x-ui**, **AWG (AmneziaWG)**, **Hysteria**, and **Caddy**.

**Strict rules for every installation, upgrade, and rollback:**
- **DO NOT** stop, restart, disable, or reconfigure `3x-ui`, `AWG`, or `Hysteria`.
- **DO NOT** modify listening ports of existing services.
- **DO NOT** modify host firewall rules (`nftables`, `iptables`, `ufw`, `firewalld`) or network interfaces (`ip`, tunnel devices).
- **DO NOT** overwrite or replace the existing Caddy configuration; only **append or `import`** the additive snippet in `deploy/caddy/meshvpn-admin.caddy.snippet`, validate with `caddy validate`, and reload gracefully.
- Bind `meshvpn-admin-api` (`127.0.0.1:18200`) and optional Reverb (`127.0.0.1:18280`) strictly to loopback (`SERVER_HOST=127.0.0.1`, `REVERB_SERVER_HOST=127.0.0.1`).
- **Single-replica requirement:** `serve` runs in-process periodic ticks (`users-project-oplog`, `fleet-poll-health`, `fleet-sweep-stale`) without distributed leader election. Run only **one** `meshvpn-admin-api serve` instance per database.

## 2. Reproducible Release Build

1. Build the Admin UI static bundle (`dist/`) in the UI repository in HTTP mode with `VITE_BASE_PATH` set to the exact secret prefix (matching `ACCESS_PATH_PREFIX` in `/etc/meshvpn-admin-api/env`) so static assets, router history, same-origin API calls (`/replace-with-prefix/api/v1`, `/replace-with-prefix/up`), and optional Reverb WebSocket connections (`/replace-with-prefix/app/<key>`) are all scoped strictly under `/replace-with-prefix/`:
   ```sh
   VITE_API_MODE=http \
   VITE_BASE_PATH="/replace-with-prefix/" \
   pnpm build
   ```
   - `VITE_API_BASE_URL` may be omitted for same-origin deployments (it defaults to `<VITE_BASE_PATH>api/v1` on the current origin), or set explicitly to `https://admin.example.invalid/replace-with-prefix/api/v1`.
   - If `BROADCAST_CONNECTION=reverb` is enabled on the same origin behind Caddy, also pass `VITE_REVERB_APP_KEY="<key>"` (and `VITE_REVERB_PATH` if `REVERB_SERVER_PATH` is non-empty).
   - If `ACCESS_PATH_PREFIX` is intentionally disabled, omit `VITE_BASE_PATH` (defaults to `/`).

2. Build the reproducible release archive (static `linux/amd64` API binary + UI `dist/` + `deploy/` templates + SHA-256 manifests):
   ```sh
   ADMIN_UI_DIST=/path/to/meshvpn-admin-ui/dist ./deploy/build.sh
   ```
   Outputs in `bin/release/` (configurable via `OUT_DIR`):
   - `meshvpn-admin-release-linux-amd64.tar.gz`
   - `SHA256SUMS`

3. Verify reproducibility and checksums:
   ```sh
   (cd bin/release && sha256sum -c SHA256SUMS)
   ```

## 3. Target Host Installation

All examples below use documentation placeholders (`admin.example.invalid`, `192.0.2.10`). Replace them only on the target host in local non-committed files.

1. Create the dedicated unprivileged service users and directories (Reverb runs under its own user so it cannot read API secrets):
   ```sh
   sudo useradd --system --home-dir /var/lib/meshvpn-admin-api --create-home \
     --shell /usr/sbin/nologin --user-group meshvpn-api
   # Optional (required only when enabling meshvpn-admin-reverb.service):
   sudo useradd --system --home-dir /var/lib/meshvpn-admin-reverb --create-home \
     --shell /usr/sbin/nologin --user-group meshvpn-reverb
   sudo install -d -o root -g root -m 0755 /opt/meshvpn-admin-api/releases /etc/meshvpn-admin-api
   ```

2. Transfer and verify the release archive, then extract into a versioned release directory:
   ```sh
   sha256sum -c SHA256SUMS
   RELEASE_ID="rel-$(date -u +%Y%m%dT%H%M%SZ)"
   sudo install -d -o root -g root -m 0755 "/opt/meshvpn-admin-api/releases/${RELEASE_ID}"
   sudo tar -xzf meshvpn-admin-release-linux-amd64.tar.gz -C "/opt/meshvpn-admin-api/releases/${RELEASE_ID}"
   (cd "/opt/meshvpn-admin-api/releases/${RELEASE_ID}" && sha256sum -c SHA256SUMS)
   sudo ln -sfn "/opt/meshvpn-admin-api/releases/${RELEASE_ID}" /opt/meshvpn-admin-api/current
   ```

3. Create `/etc/meshvpn-admin-api/env` from `deploy/env.example` with strict `0600` permissions (and `/etc/meshvpn-admin-api/reverb.env` owned by `meshvpn-reverb` if enabling Reverb):
   ```sh
   sudo install -o meshvpn-api -g meshvpn-api -m 0600 \
     /opt/meshvpn-admin-api/current/deploy/env.example /etc/meshvpn-admin-api/env
   # Optional (only if BROADCAST_CONNECTION=reverb; contains only ACCESS_PATH_PREFIX and REVERB_*):
   sudo install -o meshvpn-reverb -g meshvpn-reverb -m 0600 \
     /opt/meshvpn-admin-api/current/deploy/reverb.env.example /etc/meshvpn-admin-api/reverb.env
   ```

4. Generate required secrets locally on the host and place them in `/etc/meshvpn-admin-api/env` (never commit them):
   - `APP_KEY`:
     ```sh
     /opt/meshvpn-admin-api/current/bin/meshvpn-admin-api key:generate --show
     ```
   - `SIGNER_MASTER_KEY` (32 random bytes as 64 hex characters, or `base64:<44 chars>`):
     ```sh
     openssl rand -hex 32
     ```
   - `ACCESS_PATH_PREFIX`: random path segment such as `/<random-token>` (recommended), and update `APP_URL` to match.
   - `TRUSTED_PROXIES`: set to `127.0.0.1` for local Caddy, or the upstream proxy IP/CIDR (e.g. `192.0.2.10`). Never set `*` (startup rejects wildcards).
   - `DATABASE_URL`: PostgreSQL DSN (recommended: local PostgreSQL bound to `127.0.0.1:5432` or a private DB host). Ensure the database and dedicated role exist before running migrations.
   - If enabling Reverb (`BROADCAST_CONNECTION=reverb`), generate `REVERB_APP_ID`, `REVERB_APP_KEY`, and `REVERB_APP_SECRET`, place the matching `ACCESS_PATH_PREFIX` and `REVERB_*` values into `/etc/meshvpn-admin-api/reverb.env` (never include `SIGNER_MASTER_KEY`, `DATABASE_URL`, or `APP_KEY` in `reverb.env`), and set `REVERB_APP_ALLOWED_ORIGINS=admin.example.invalid`.

5. Helper shell pattern to run CLI commands with `/etc/meshvpn-admin-api/env` loaded under `meshvpn-api`:
   ```sh
   run_api_cli() {
     sudo -u meshvpn-api sh -c 'set -a && . /etc/meshvpn-admin-api/env && set +a && exec /opt/meshvpn-admin-api/current/bin/meshvpn-admin-api "$@"' _ "$@"
   }
   ```

## 4. Database Migrations & Initial Bootstrap

1. Run forward-only database migrations (`--force` is required when `APP_ENV=production`) and inspect status:
   ```sh
   run_api_cli migrate --force
   run_api_cli migrate:status
   ```
   All 18 migrations (`0001_01_01_000000_create_cache_tables` through `0001_01_01_000017_add_server_poll_managed`) must show as applied.

2. Create the initial `owner` operator (passwords are read only from prompt or `--password-stdin`, never CLI arguments):
   ```sh
   run_api_cli operator:create --handle=admin --role=owner
   ```
   Other operator lifecycle commands from `commands/`:
   - `operator:password --handle=<handle>` (changes password and revokes all sessions and known browsers)
   - `operator:disable --handle=<handle>` (disables account and revokes all sessions and known browsers)

3. Import the delegated Ed25519 signer key for each managed network (required for seat lease and user/device mutations; `root` and `recovery` keys are rejected). Store the authority peer JSON (which may contain an ADR-0043 secret base path) in a `0600` file owned by `meshvpn-api` rather than passing `--peers` on the command line, so it is never exposed in `/proc/<pid>/cmdline`, shell history, or `sudo` logs:
   ```sh
   sudo install -o meshvpn-api -g meshvpn-api -m 0600 /dev/null /etc/meshvpn-admin-api/peers.json
   # Write [{"url":"https://auth.example.invalid:8443/<secret-path>","sign_key":"<64-hex-ed25519-pub>","enabled":true,"priority":0}] into /etc/meshvpn-admin-api/peers.json
   printf '%s\n' "$DELEGATED_KEY_SEED_HEX" | run_api_cli signer:import \
     --network <64-hex-network-id> \
     --role service \
     --peers-file /etc/meshvpn-admin-api/peers.json \
     --key-stdin
   sudo shred -u /etc/meshvpn-admin-api/peers.json
   ```
   (Use `--incarnation`, `--last-seq`, `--prev-op-hash`, or `--rotate` as needed per `signer:import --help`.)

## 5. Systemd Service Installation

1. Install the hardened API unit:
   ```sh
   sudo install -o root -g root -m 0644 \
     /opt/meshvpn-admin-api/current/deploy/systemd/meshvpn-admin-api.service \
     /etc/systemd/system/meshvpn-admin-api.service
   ```
2. Optional — if `BROADCAST_CONNECTION=reverb`, also install the Reverb unit:
   ```sh
   sudo install -o root -g root -m 0644 \
     /opt/meshvpn-admin-api/current/deploy/systemd/meshvpn-admin-reverb.service \
     /etc/systemd/system/meshvpn-admin-reverb.service
   ```
   Note: when `BROADCAST_CONNECTION=reverb` and `ACCESS_PATH_PREFIX` is empty, broadcasts are queued onto `QUEUE_CONNECTION` (run `meshvpn-admin-api queue:work` or set `QUEUE_CONNECTION=sync`). When `ACCESS_PATH_PREFIX` is set, the API publishes directly to Reverb.

3. Reload systemd and start only the MeshVPN units:
   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now meshvpn-admin-api.service
   # If Reverb is enabled:
   # sudo systemctl enable --now meshvpn-admin-reverb.service
   ```

## 6. Additive Reverse Proxy Configuration (Caddy)

1. Copy the snippet to a drop-in path (adjust `admin.example.invalid` and `/replace-with-prefix` to match `APP_URL` and `ACCESS_PATH_PREFIX`):
   ```sh
   sudo install -d -m 0755 /etc/caddy/conf.d
   sudo install -o root -g root -m 0644 \
     /opt/meshvpn-admin-api/current/deploy/caddy/meshvpn-admin.caddy.snippet \
     /etc/caddy/conf.d/meshvpn-admin.caddy
   ```
2. Edit `/etc/caddy/conf.d/meshvpn-admin.caddy` and **append** `import /etc/caddy/conf.d/meshvpn-admin.caddy` to your existing `/etc/caddy/Caddyfile` (or merge only the `handle /replace-with-prefix` and `handle /replace-with-prefix/*` blocks into an existing site block). Do **not** overwrite `/etc/caddy/Caddyfile` or change existing listeners/ports.
   Keep Reverb on loopback behind the proxy. The WebSocket proxy must close
   streams after an absolute lifetime shorter than the 24-hour lease retention
   period (the snippet uses `stream_timeout 1h`). A signed subscription can be
   used later on its original socket. Idle timeouts alone cannot bound that
   delay. The API retries revocation every 15 seconds while it retains the
   grant. After a disconnect, reconnect and authorize the new socket.

3. Keep all Admin API, optional Reverb, **and** Admin UI static assets confined under `/replace-with-prefix/`, with requests outside the prefix returning HTTP `404` (`404 page not found`). Never serve the UI from a root catch-all when `ACCESS_PATH_PREFIX` is set, or the JS bundle will reveal the secret prefix and unprefixed `/up` will return `200`. Keep `handle` (never `handle_path`) on the outer block and API/Reverb matchers so `ACCESS_PATH_PREFIX` is forwarded intact to the Go API and Reverb (only the inner UI static handler strips the prefix with `uri strip_prefix`), and ensure UI + API share the same origin so the `SameSite=Strict; Secure; HttpOnly` known-browser cookie (`pref`) works.
4. Validate and gracefully reload Caddy:
   ```sh
   sudo caddy validate --config /etc/caddy/Caddyfile
   sudo systemctl reload caddy
   ```

## 7. Database Backup and Verifiable Restore

### Backup (PostgreSQL)

Create a consistent custom-format dump with checksum and table row-count manifest (`0600` permissions). Pass PostgreSQL connection details via `libpq` environment variables (`PGHOST`, `PGPORT`, `PGUSER`, `PGDATABASE`, `PGSSLMODE`, and `PGPASSFILE` / `PGPASSWORD`) — **never** pass `${DATABASE_URL}` or passwords on `pg_dump` / `psql` / `pg_restore` command lines (`argv` is visible in `/proc/<pid>/cmdline` and shell history):

```sh
BACKUP_DIR="/var/backups/meshvpn-admin-api"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
sudo install -d -o root -g root -m 0700 "${BACKUP_DIR}"

# Export libpq connection settings from DATABASE_URL (or use PGPASSFILE=/etc/meshvpn-admin-api/pgpass)
# without putting credentials in process argv.
(
  set -a
  . /etc/meshvpn-admin-api/env
  set +a

  eval "$(python3 - <<'PY'
import os, shlex, urllib.parse
u = urllib.parse.urlparse(os.environ["DATABASE_URL"])
qs = urllib.parse.parse_qs(u.query)
pairs = {
    "PGHOST": u.hostname or "127.0.0.1",
    "PGPORT": str(u.port or 5432),
    "PGUSER": urllib.parse.unquote(u.username or ""),
    "PGPASSWORD": urllib.parse.unquote(u.password or ""),
    "PGDATABASE": u.path.lstrip("/"),
    "PGSSLMODE": qs.get("sslmode", ["prefer"])[0],
}
for k, v in pairs.items():
    print(f"export {k}={shlex.quote(v)}")
PY
)"

  pg_dump --format=custom --no-owner --no-privileges \
    --file="${BACKUP_DIR}/meshvpn_admin_${STAMP}.dump"

  psql -Atc "
    SELECT 'operators:' || count(*) FROM operators
    UNION ALL SELECT 'networks:' || count(*) FROM networks
    UNION ALL SELECT 'network_signers:' || count(*) FROM network_signers
    UNION ALL SELECT 'servers:' || count(*) FROM servers
    UNION ALL SELECT 'users:' || count(*) FROM users
    UNION ALL SELECT 'devices:' || count(*) FROM devices
    UNION ALL SELECT 'resources:' || count(*) FROM resources
    UNION ALL SELECT 'seat_leases:' || count(*) FROM seat_leases
    UNION ALL SELECT 'audit_logs:' || count(*) FROM audit_logs;
  " | sort > "${BACKUP_DIR}/meshvpn_admin_${STAMP}.counts"
)

(cd "${BACKUP_DIR}" && sha256sum "meshvpn_admin_${STAMP}.dump" "meshvpn_admin_${STAMP}.counts" > "meshvpn_admin_${STAMP}.sha256")
chmod 0600 "${BACKUP_DIR}/meshvpn_admin_${STAMP}."*
```

*(If SQLite is used for non-HA deployments, back up via `sqlite3 "$DB_PATH" ".backup '${BACKUP_DIR}/meshvpn_admin_${STAMP}.sqlite'"`, run `sqlite3 ... "PRAGMA integrity_check;"` expecting `ok`, and record `sha256sum`.)*

### Verifiable Restore Drill (Before Production Restore)

Always prove the backup restores cleanly into an isolated verification database before touching production:

1. Verify archive integrity:
   ```sh
   (cd "${BACKUP_DIR}" && sha256sum -c "meshvpn_admin_${STAMP}.sha256")
   ```
2. Restore into a scratch database `meshvpn_admin_restore_check` using a `0600` `PGPASSFILE` (or exported `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD`/`PGDATABASE` without credentials in `argv`):
   ```sh
   sudo -u postgres createdb --owner=meshvpn_api meshvpn_admin_restore_check
   PGPASSFILE=/etc/meshvpn-admin-api/pgpass \
     PGHOST=127.0.0.1 PGPORT=5432 PGUSER=meshvpn_api PGDATABASE=meshvpn_admin_restore_check PGSSLMODE=disable \
     pg_restore --no-owner --no-privileges --clean --if-exists \
       --dbname=meshvpn_admin_restore_check \
       "${BACKUP_DIR}/meshvpn_admin_${STAMP}.dump"
   ```
3. Verify schema migrations and row counts against the scratch DB (keeping `DATABASE_URL` inside the root-owned env file or subshell environment, never in `sudo` argv):
   ```sh
   sudo -u meshvpn-api sh -c 'set -a && . /etc/meshvpn-admin-api/env && set +a && DATABASE_URL="$(printf "%s" "$DATABASE_URL" | sed "s|/meshvpn_admin|/meshvpn_admin_restore_check|")" /opt/meshvpn-admin-api/current/bin/meshvpn-admin-api migrate:status'
   ```
   Compare row counts against `"${BACKUP_DIR}/meshvpn_admin_${STAMP}.counts"` and drop the scratch DB (`sudo -u postgres dropdb meshvpn_admin_restore_check`) once verified.

### Production Database Restore

> **CRITICAL — Delegated signer cursor safety and mandatory key rotation:**
> `network_signers` stores each managed network's delegated author-chain cursor (`key_id`, `incarnation`, `last_seq`, `prev_op_hash`), and `network_signer_pending_ops` may contain an in-flight op captured when the backup ran. If any ops were signed after the backup was taken, the restored database has a stale cursor. Before signing any new op, `meshvpn-admin-api` reconciles `(key_id, incarnation, last_seq, prev_op_hash)` against the authority's `SyncDigest`/`SyncOps` view and **fails closed** (refuses to sign with HTTP `409` on mismatch or HTTP `503` if no authority can be reached) so it will not sign a conflicting op at an already-used sequence number.
>
> However, MeshVPN authorities are leaderless and converge asynchronously (no quorum): a single answering peer may temporarily lag behind another authority that already accepted a higher sequence number. **Therefore, after every production database restore, rotate the delegated signer key for every managed network before starting `meshvpn-admin-api.service`.**

1. Stop only the MeshVPN services so ticks and HTTP requests do not write during restore:
   ```sh
   sudo systemctl stop meshvpn-admin-api.service
   # If Reverb is enabled:
   # sudo systemctl stop meshvpn-admin-reverb.service
   ```
2. Take a pre-restore safety dump of the current database using the Backup command above.
3. Verify the target backup checksum (`sha256sum -c ...`), then restore with `PGHOST`/`PGPORT`/`PGUSER`/`PGDATABASE`/`PGSSLMODE` + `PGPASSFILE` (or `PGPASSWORD`) set in the subshell environment (never pass credentials in `argv`): `pg_restore --clean --if-exists --no-owner --no-privileges --dbname="$PGDATABASE" ...`.
4. Verify `run_api_cli migrate:status` shows all migrations applied and compare table row counts against `.counts`.
5. Inspect `network_signers` and `network_signer_pending_ops` in the restored database using `libpq` environment variables (`PGHOST`, `PGPORT`, `PGUSER`, `PGDATABASE`, `PGPASSFILE` / `PGPASSWORD`):
   ```sh
   PGPASSFILE=/etc/meshvpn-admin-api/pgpass \
     PGHOST=127.0.0.1 PGPORT=5432 PGUSER=meshvpn_api PGDATABASE=meshvpn_admin PGSSLMODE=disable \
     psql -c "SELECT network_id, key_id, key_role, incarnation, last_seq, prev_op_hash FROM network_signers;"
   PGPASSFILE=/etc/meshvpn-admin-api/pgpass \
     PGHOST=127.0.0.1 PGPORT=5432 PGUSER=meshvpn_api PGDATABASE=meshvpn_admin PGSSLMODE=disable \
     psql -c "SELECT network_id, incarnation, seq, op_hash, created_at FROM network_signer_pending_ops;"
   ```
   If `network_signer_pending_ops` contains a stale row captured at backup time, decide its fate before rotating: once you retire the old signer key in step 6, clear the stale pending row (`DELETE FROM network_signer_pending_ops WHERE network_id = '<64-hex-network-id>';`) because `signer:import --rotate` refuses to overwrite a signer while a pending op row exists.
6. **Rotate the delegated signer key for every managed network (mandatory before starting the API):**
   - On your offline/admin workstation with `meshctl`, generate and admit a **new** delegated Ed25519 key (`service` or `admin` role with the required scopes; never `root` or `recovery`) into the network trust chain, and issue a **`forward` removal** (`RemoveKey` in `forward` mode) for the old delegated key so previously accepted ops stay valid while the old key can never sign new valid ops.
   - Wait until the pinned authorities have synced the new trust-chain head containing the new key and the old key's `forward` removal.
   - Import the new delegated key into the restored database with `signer:import --rotate` using a `0600` `--peers-file` (starts cleanly at `--incarnation 1 --last-seq 0`):
     ```sh
     sudo install -o meshvpn-api -g meshvpn-api -m 0600 /dev/null /etc/meshvpn-admin-api/peers.json
     # Write peer JSON into /etc/meshvpn-admin-api/peers.json
     printf '%s\n' "$NEW_DELEGATED_KEY_SEED_HEX" | run_api_cli signer:import \
       --network <64-hex-network-id> \
       --role service \
       --peers-file /etc/meshvpn-admin-api/peers.json \
       --key-stdin \
       --rotate
     sudo shred -u /etc/meshvpn-admin-api/peers.json
     ```
   - *(Emergency fallback only — if trust-chain key rotation via `meshctl` is temporarily unavailable: verify the highest incarnation ever used for that `key_id` across **all** authorities, re-import the existing key with `--rotate --incarnation <higher-unused-incarnation> --last-seq 0`, and rotate to a brand-new delegated key as soon as trust-chain access is restored.)*
7. Start the services (`sudo systemctl start meshvpn-admin-api.service`, and `meshvpn-admin-reverb.service` if enabled) and run the Section 9 checks, confirming that a read and a test write succeed without a signer cursor conflict.

## 8. Upgrade and Rollback

> **Note:** Database migrations in `database/migrations/` are **forward-only** (there are no down-migrations). Always take a verified database backup before running migrations on an upgrade.

### Upgrade

1. Build and verify the new release archive (`bin/release/SHA256SUMS`), transfer it to the host, and extract into `/opt/meshvpn-admin-api/releases/<NEW_RELEASE>`.
2. Run a pre-upgrade DB backup (Section 7) and verify its checksum.
3. Stop `meshvpn-admin-api.service` (and `meshvpn-admin-reverb.service` if enabled).
4. Atomically switch the `current` symlink:
   ```sh
   sudo ln -sfn "/opt/meshvpn-admin-api/releases/<NEW_RELEASE>" /opt/meshvpn-admin-api/current
   ```
5. Run pending migrations and verify status:
   ```sh
   run_api_cli migrate --force
   run_api_cli migrate:status
   ```
6. Start `meshvpn-admin-api.service` (and `meshvpn-admin-reverb.service` if enabled) and execute Section 9 verification.

### Rollback

1. Stop `meshvpn-admin-api.service` (and `meshvpn-admin-reverb.service` if enabled).
2. Switch `current` back to the previous release directory:
   ```sh
   sudo ln -sfn "/opt/meshvpn-admin-api/releases/<OLD_RELEASE>" /opt/meshvpn-admin-api/current
   ```
3. If the upgrade ran new migrations, restore the pre-upgrade database backup using the full Production Database Restore procedure in Section 7 (including delegated signer key rotation) and verify `run_api_cli migrate:status`.
4. Start `meshvpn-admin-api.service` (and `meshvpn-admin-reverb.service` if enabled) and re-run Section 9 checks.

## 9. Post-Install Verification Checklist

1. **Service health & logs:**
   ```sh
   sudo systemctl status meshvpn-admin-api.service --no-pager
   sudo journalctl -u meshvpn-admin-api.service -n 50 --no-pager
   ```
2. **Loopback-only listeners (confirm existing `3x-ui` / `AWG` / `Hysteria` / `Caddy` ports were not altered):**
   ```sh
   ss -tlnp | grep -E '18200|18280'
   ```
3. **Migration status:**
   ```sh
   run_api_cli migrate:status
   ```
4. **Secret path prefix enforcement (when `ACCESS_PATH_PREFIX` is set):**
   - Requests outside the prefix (including `/` and `/up`) must return HTTP `404` with exact body `404 page not found` and must **not** serve `index.html`:
     ```sh
     curl -i https://admin.example.invalid/
     curl -i https://admin.example.invalid/up
     ```
   - Requests inside the prefix must serve the Admin UI (`200`) and health endpoint (`200` `{"status":"ok"}`):
     ```sh
     curl -fsS -I https://admin.example.invalid/replace-with-prefix/
     curl -fsS https://admin.example.invalid/replace-with-prefix/up
     ```
5. **Authentication, cookie scoping, and `TRUSTED_PROXIES` verification:**
   - Sign in through the Admin UI at `https://admin.example.invalid/replace-with-prefix/` (or `POST /replace-with-prefix/api/v1/auth/login`).
   - Confirm the `Set-Cookie` header for `pref` carries `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/replace-with-prefix/api/v1/auth`.
   - Call `GET /replace-with-prefix/api/v1/auth/session` and `GET /replace-with-prefix/api/v1/auth/sessions` and verify `created_ip` / `remote_ip` reflects the real client IP (not `127.0.0.1`).
   - Call `GET /replace-with-prefix/api/v1/networks` and confirm the configured network list loads.
