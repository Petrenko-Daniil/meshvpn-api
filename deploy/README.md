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

1. Build the Admin UI static bundle (`dist/`) in the UI repository with HTTP mode and the production origin/prefix (so the UI and API share the same origin):
   ```sh
   VITE_API_MODE=http \
   VITE_API_BASE_URL="https://admin.example.invalid/replace-with-prefix/api/v1" \
   pnpm build
   ```
   (Omit `/replace-with-prefix` if `ACCESS_PATH_PREFIX` is intentionally disabled.)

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

1. Create the dedicated unprivileged service user and directories:
   ```sh
   sudo useradd --system --home-dir /var/lib/meshvpn-admin-api --create-home \
     --shell /usr/sbin/nologin --user-group meshvpn-api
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

3. Create `/etc/meshvpn-admin-api/env` from `deploy/env.example` with strict `0600` permissions:
   ```sh
   sudo install -o meshvpn-api -g meshvpn-api -m 0600 \
     /opt/meshvpn-admin-api/current/deploy/env.example /etc/meshvpn-admin-api/env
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
   - If enabling Reverb (`BROADCAST_CONNECTION=reverb`), generate `REVERB_APP_ID`, `REVERB_APP_KEY`, and `REVERB_APP_SECRET`, and set `REVERB_APP_ALLOWED_ORIGINS=admin.example.invalid`.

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

3. Import the delegated Ed25519 signer key for each managed network (required for seat lease and user/device mutations; `root` and `recovery` keys are rejected):
   ```sh
   printf '%s\n' "$DELEGATED_KEY_SEED_HEX" | run_api_cli signer:import \
     --network <64-hex-network-id> \
     --role service \
     --peers '[{"url":"https://auth.example.invalid:8443","sign_key":"<64-hex-ed25519-pub>","enabled":true,"priority":0}]' \
     --key-stdin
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
2. Edit `/etc/caddy/conf.d/meshvpn-admin.caddy` and **append** `import /etc/caddy/conf.d/meshvpn-admin.caddy` to your existing `/etc/caddy/Caddyfile` (or merge only the `@meshvpn_api` / `@meshvpn_reverb` / UI `handle` blocks into an existing site block). Do **not** overwrite `/etc/caddy/Caddyfile` or change existing listeners/ports.
3. Ensure `handle` (never `handle_path`) is used so `ACCESS_PATH_PREFIX` is not stripped, and ensure UI + API share the same origin so the `SameSite=Strict; Secure; HttpOnly` known-browser cookie (`pref`) works.
4. Validate and gracefully reload Caddy:
   ```sh
   sudo caddy validate --config /etc/caddy/Caddyfile
   sudo systemctl reload caddy
   ```

## 7. Database Backup and Verifiable Restore

### Backup (PostgreSQL)

Create a consistent custom-format dump with checksum and table row-count manifest (`0600` permissions):

```sh
BACKUP_DIR="/var/backups/meshvpn-admin-api"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
sudo install -d -o root -g root -m 0700 "${BACKUP_DIR}"

# Load DATABASE_URL in a subshell without printing secrets.
(
  set -a
  . /etc/meshvpn-admin-api/env
  set +a

  pg_dump --format=custom --no-owner --no-privileges \
    --file="${BACKUP_DIR}/meshvpn_admin_${STAMP}.dump" "${DATABASE_URL}"

  psql "${DATABASE_URL}" -Atc "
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
2. Restore into a scratch database `meshvpn_admin_restore_check`:
   ```sh
   sudo -u postgres createdb --owner=meshvpn_api meshvpn_admin_restore_check
   pg_restore --no-owner --no-privileges --clean --if-exists \
     --dbname="postgres://meshvpn_api:<password>@127.0.0.1:5432/meshvpn_admin_restore_check?sslmode=disable" \
     "${BACKUP_DIR}/meshvpn_admin_${STAMP}.dump"
   ```
3. Verify schema migrations and row counts against the scratch DB:
   ```sh
   sudo -u meshvpn-api sh -c 'set -a && . /etc/meshvpn-admin-api/env && set +a && DATABASE_URL="postgres://meshvpn_api:<password>@127.0.0.1:5432/meshvpn_admin_restore_check?sslmode=disable" /opt/meshvpn-admin-api/current/bin/meshvpn-admin-api migrate:status'
   ```
   Compare row counts against `"${BACKUP_DIR}/meshvpn_admin_${STAMP}.counts"` and drop the scratch DB (`sudo -u postgres dropdb meshvpn_admin_restore_check`) once verified.

### Production Database Restore

1. Stop only the MeshVPN services so ticks and HTTP requests do not write during restore:
   ```sh
   sudo systemctl stop meshvpn-admin-api.service
   # If Reverb is enabled:
   # sudo systemctl stop meshvpn-admin-reverb.service
   ```
2. Take a pre-restore safety dump of the current database using the Backup command above.
3. Verify the target backup checksum (`sha256sum -c ...`), then restore with `pg_restore --clean --if-exists --no-owner --no-privileges --dbname="${DATABASE_URL}" ...`.
4. Verify `run_api_cli migrate:status` shows all migrations applied and compare table row counts against `.counts`.
5. Start the services (`sudo systemctl start meshvpn-admin-api.service`) and run the Section 9 checks.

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
3. If the upgrade ran new migrations, restore the pre-upgrade database backup (Section 7) and verify `run_api_cli migrate:status`.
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
   - Request outside the prefix must return HTTP `404` with exact body `404 page not found`:
     ```sh
     curl -i https://admin.example.invalid/up
     ```
   - Request inside the prefix must return HTTP `200` `{"status":"ok"}`:
     ```sh
     curl -fsS https://admin.example.invalid/replace-with-prefix/up
     ```
5. **Authentication, cookie scoping, and `TRUSTED_PROXIES` verification:**
   - Sign in through the Admin UI at `https://admin.example.invalid/` (or `POST /replace-with-prefix/api/v1/auth/login`).
   - Confirm the `Set-Cookie` header for `pref` carries `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/replace-with-prefix/api/v1/auth`.
   - Call `GET /replace-with-prefix/api/v1/auth/session` and `GET /replace-with-prefix/api/v1/auth/sessions` and verify `created_ip` / `remote_ip` reflects the real client IP (not `127.0.0.1`).
   - Call `GET /replace-with-prefix/api/v1/networks` and confirm the configured network list loads.
