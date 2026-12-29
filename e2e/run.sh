#!/usr/bin/env bash
set -euo pipefail

# Single-command reproducible live E2E harness for MeshVPN.
# Runs purely on 127.0.0.1 with disposable keys under E2E_WORK_DIR.

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
API_DIR=$(cd "${SCRIPT_DIR}/.." && pwd)
UMBRELLA_DIR=$(cd "${API_DIR}/.." && pwd)
SERVER_DIR="${SERVER_DIR:-${UMBRELLA_DIR}/server}"
CORE_DIR="${CORE_DIR:-${UMBRELLA_DIR}/core}"

if [[ -z "${ADMIN_UI_DIR:-}" ]]; then
  echo "error: ADMIN_UI_DIR is required (path to meshvpn-admin-ui checkout)" >&2
  exit 1
fi
if [[ ! -d "${ADMIN_UI_DIR}" ]]; then
  echo "error: ADMIN_UI_DIR does not exist: ${ADMIN_UI_DIR}" >&2
  exit 1
fi
UI_DIR=$(cd "${ADMIN_UI_DIR}" && pwd)
if [[ ! -x "${UI_DIR}/node_modules/.bin/vite" ]]; then
  echo "error: vite not found at ${UI_DIR}/node_modules/.bin/vite (install UI dependencies first)" >&2
  exit 1
fi
if [[ ! -d "${SERVER_DIR}" ]]; then
  echo "error: SERVER_DIR does not exist: ${SERVER_DIR}" >&2
  exit 1
fi
if [[ ! -d "${CORE_DIR}" ]]; then
  echo "error: CORE_DIR does not exist: ${CORE_DIR}" >&2
  exit 1
fi

E2E_WORK_DIR="${E2E_WORK_DIR:-${API_DIR}/.e2e-work}"
mkdir -p "${E2E_WORK_DIR}"
E2E_ROOT=$(cd "${E2E_WORK_DIR}" && pwd)
BIN_DIR="${E2E_ROOT}/bin"
RUN_DIR="${E2E_ROOT}/run"
SHOTS_DIR="${E2E_ROOT}/shots"
LOGS_DIR="${E2E_ROOT}/logs"
BUILD_LOCK_FILE="${BUILD_LOCK_FILE:-${E2E_ROOT}/build.lock}"

export TMPDIR="${TMPDIR:-${E2E_ROOT}/tmp}"
export GOTMPDIR="${GOTMPDIR:-${TMPDIR}}"
export TEMP="${TEMP:-${TMPDIR}}"
export TMP="${TMP:-${TMPDIR}}"
export GOPROXY="${GOPROXY:-off}"
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy || true
export NO_PROXY="127.0.0.1,localhost"
export no_proxy="127.0.0.1,localhost"

if [[ -z "${GOWORK:-}" ]]; then
  if [[ -f "${UMBRELLA_DIR}/go.work" ]]; then
    GOWORK="${UMBRELLA_DIR}/go.work"
  else
    GOWORK="off"
  fi
fi
export GOWORK

export XDG_CONFIG_HOME="${RUN_DIR}/xdg-config"
export XDG_CACHE_HOME="${RUN_DIR}/xdg-cache"
export XDG_DATA_HOME="${RUN_DIR}/xdg-data"
export XDG_RUNTIME_DIR="${RUN_DIR}/xdg-runtime"

MESHD_PID=""
REVERB_PID=""
API_PID=""
UI_PID=""
CHROMIUM_PID=""

stop_pid() {
  local pid="$1"
  if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
    kill -TERM "${pid}" 2>/dev/null || true
    for _ in $(seq 1 25); do
      if ! kill -0 "${pid}" 2>/dev/null; then
        return 0
      fi
      sleep 0.1
    done
    kill -KILL "${pid}" 2>/dev/null || true
  fi
}

cleanup() {
  local rc=$?
  set +e
  stop_pid "${CHROMIUM_PID}"
  stop_pid "${UI_PID}"
  stop_pid "${API_PID}"
  stop_pid "${REVERB_PID}"
  stop_pid "${MESHD_PID}"
  rm -f "${RUN_DIR}/e2e-config.json"
  exit "${rc}"
}
trap cleanup EXIT INT TERM

if [[ -n "${GOCACHE:-}" ]]; then
  mkdir -p "${GOCACHE}"
fi
mkdir -p "${TMPDIR}" "${GOTMPDIR}" "${BIN_DIR}" "${SHOTS_DIR}" "${LOGS_DIR}"
rm -rf "${RUN_DIR}"
mkdir -p "${RUN_DIR}" "${XDG_CONFIG_HOME}" "${XDG_CACHE_HOME}" "${XDG_DATA_HOME}" "${XDG_RUNTIME_DIR}"
chmod 700 "${RUN_DIR}" "${XDG_RUNTIME_DIR}"
rm -f "${SHOTS_DIR}"/*.png "${LOGS_DIR}"/*.log "${LOGS_DIR}"/*.json

echo "[e2e] Allocating ephemeral localhost ports..."
read -r AUTH_PORT API_PORT UI_PORT CDP_PORT REVERB_PORT < <(
  python3 - <<'PY'
import socket
socks = []
ports = []
try:
    for _ in range(5):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(str(s.getsockname()[1]))
        socks.append(s)
finally:
    for s in socks:
        s.close()
print(" ".join(ports))
PY
)

REVERB_APP_ID_VAL="e2e-meshvpn"
REVERB_APP_KEY_VAL=$(python3 -c 'import secrets; print("e2e-key-" + secrets.token_hex(8))')
REVERB_APP_SECRET_VAL=$(python3 -c 'import secrets; print(secrets.token_hex(24))')

echo "[e2e] Building meshd, meshctl, admin-api and live Admin UI bundle under build lock..."
API_GOWORK="${API_GOWORK:-}"
if [[ -z "${API_GOWORK}" ]]; then
  if [[ "${GOWORK}" == "off" ]] || (cd "${API_DIR}" && GOWORK="${GOWORK}" go list . >/dev/null 2>&1); then
    API_GOWORK="${GOWORK}"
  else
    API_GOWORK="off"
  fi
fi
(
  flock 9
  SERVER_TAGS="with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor"
  (cd "${SERVER_DIR}" && GOWORK="${GOWORK}" CGO_ENABLED=0 nice -n 19 go build -tags "${SERVER_TAGS}" -o "${BIN_DIR}/meshd" ./cmd/meshd)
  (cd "${CORE_DIR}" && GOWORK="${GOWORK}" CGO_ENABLED=0 nice -n 19 go build -o "${BIN_DIR}/meshctl" ./cmd/meshctl)
  (cd "${API_DIR}" && GOWORK="${API_GOWORK}" GOFLAGS="${GOFLAGS:--mod=readonly}" nice -n 19 go build -o "${BIN_DIR}/admin-api" .)
  (
    cd "${UI_DIR}"
    VITE_API_MODE=http \
    VITE_API_BASE_URL="http://127.0.0.1:${API_PORT}/api/v1" \
    VITE_REVERB_APP_KEY="${REVERB_APP_KEY_VAL}" \
    VITE_REVERB_HOST="127.0.0.1" \
    VITE_REVERB_PORT="${REVERB_PORT}" \
    VITE_REVERB_SCHEME="http" \
    VITE_MOCK_PENDING=false \
    VITE_MOCK_LEGACY=false \
    nice -n 19 ./node_modules/.bin/vite build --outDir "${RUN_DIR}/ui-dist" --emptyOutDir > "${LOGS_DIR}/vite-build.log" 2>&1
  )
) 9>"${BUILD_LOCK_FILE}"

echo "[e2e] Generating disposable authority keys and meshctl network..."
AUTH_KEY_DIR="${RUN_DIR}/auth-keys"
AUTH_DATA_DIR="${RUN_DIR}/auth-data"
MESHCTL_DIR="${RUN_DIR}/meshctl"
SECRETS_FILE="${RUN_DIR}/authority.secrets"
mkdir -p "${AUTH_KEY_DIR}" "${AUTH_DATA_DIR}" "${MESHCTL_DIR}"

"${BIN_DIR}/meshd" init-keys \
  --dir "${AUTH_KEY_DIR}" \
  --authority \
  --authority-url "https://127.0.0.1:${AUTH_PORT}" \
  --json > "${RUN_DIR}/init-keys.json"
chmod 600 "${RUN_DIR}/init-keys.json"

"${BIN_DIR}/meshctl" --state-dir "${MESHCTL_DIR}" --json \
  init --name "e2e-mesh" --no-passphrase > "${RUN_DIR}/meshctl-init.json"
chmod 600 "${RUN_DIR}/meshctl-init.json"

read -r NETWORK_ID < <(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["network_id"])' "${RUN_DIR}/meshctl-init.json")
read -r NODE_ID < <(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_id"])' "${RUN_DIR}/init-keys.json")
read -r SIGN_KEY < <(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sign_key"])' "${RUN_DIR}/init-keys.json")
read -r ISSUER_KEY < <(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["issuer_key"])' "${RUN_DIR}/init-keys.json")
read -r AUTHORITY_URL < <(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["authority_url"])' "${RUN_DIR}/init-keys.json")

"${BIN_DIR}/meshctl" --state-dir "${MESHCTL_DIR}" --json \
  key add --authority-issuer --public-key "${ISSUER_KEY}" --label local-auth-issuer > /dev/null

"${BIN_DIR}/meshctl" --state-dir "${MESHCTL_DIR}" --json \
  key add --role admin --scopes "users:write,res:lease" --label api-delegated-admin > "${RUN_DIR}/delegated-key.json"
chmod 600 "${RUN_DIR}/delegated-key.json"

"${BIN_DIR}/meshctl" --state-dir "${MESHCTL_DIR}" --json \
  authority secrets export --out "${SECRETS_FILE}" > /dev/null
chmod 600 "${SECRETS_FILE}"

python3 - <<'PY' "${RUN_DIR}/meshd.json" "${NETWORK_ID}" "${AUTH_KEY_DIR}" "${AUTH_DATA_DIR}" "${AUTH_PORT}" "${SECRETS_FILE}" "${RUN_DIR}/init-keys.json"
import json, os, sys
out_path, net_id, key_dir, data_dir, port, secrets_file, init_keys_path = sys.argv[1:]
ik = json.load(open(init_keys_path))
cfg = {
    "roles": ["authority"],
    "network_id": net_id,
    "key_dir": key_dir,
    "data_dir": data_dir,
    "log_level": "warn",
    "authority": {
        "listen_addr": f"127.0.0.1:{port}",
        "secrets_file": secrets_file,
        "api_paths": [ik["api_path"]],
        "sub_paths": [ik["sub_path"]],
    },
}
with open(out_path, "w") as f:
    json.dump(cfg, f, indent=2)
os.chmod(out_path, 0o600)
PY

echo "[e2e] Starting local meshd authority on 127.0.0.1:${AUTH_PORT}..."
"${BIN_DIR}/meshd" run --config "${RUN_DIR}/meshd.json" > "${LOGS_DIR}/meshd.log" 2>&1 &
MESHD_PID=$!

python3 - <<'PY' "127.0.0.1" "${AUTH_PORT}"
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            sys.exit(0)
    except OSError:
        time.sleep(0.1)
raise SystemExit("meshd failed to bind port in time")
PY

"${BIN_DIR}/meshctl" --state-dir "${MESHCTL_DIR}" \
  authority add --url "${AUTHORITY_URL}" --sign-key "${SIGN_KEY}" --node-id "${NODE_ID}" > /dev/null
"${BIN_DIR}/meshctl" --state-dir "${MESHCTL_DIR}" --json sync push > "${RUN_DIR}/sync-push.json"
python3 - <<'PY' "${RUN_DIR}/sync-push.json"
import json, sys
res = json.load(open(sys.argv[1]))
if not res.get("ok"):
    raise SystemExit(f"meshctl sync push failed: {res}")
PY

echo "[e2e] Initializing SQLite database, operator and delegated signer for admin-api..."
APP_KEY_VAL=$(python3 -c 'import base64,secrets; print("base64:" + base64.b64encode(secrets.token_bytes(32)).decode())')
SIGNER_MASTER_KEY_VAL=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
OP_PASS_VAL=$(python3 -c 'import secrets; print("E2eOp!" + secrets.token_hex(12))')
DELEGATED_KEY_FILE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key_file"])' "${RUN_DIR}/delegated-key.json")
DELEGATED_SEED_HEX=$(python3 - <<'PY' "${DELEGATED_KEY_FILE}"
import base64, json, sys
doc = json.load(open(sys.argv[1]))
print(base64.b64decode(doc["plain"]["seed"]).hex())
PY
)
PEERS_JSON=$(python3 - <<'PY' "${AUTHORITY_URL}" "${SIGN_KEY}" "${NODE_ID}"
import json, sys
url, sign_key, node_id = sys.argv[1:]
print(json.dumps([{"url": url, "sign_key": sign_key, "node_id": node_id, "enabled": True, "priority": 1}]))
PY
)

export APP_NAME="MeshVPN Admin API"
export APP_ENV="local"
export APP_DEBUG="false"
export APP_KEY="${APP_KEY_VAL}"
export APP_URL="http://127.0.0.1:${API_PORT}"
export SERVER_HOST="127.0.0.1"
export SERVER_PORT="${API_PORT}"
export DATABASE_URL="sqlite://${RUN_DIR}/api.sqlite"
export BCRYPT_ROUNDS="4"
export SIGNER_MASTER_KEY="${SIGNER_MASTER_KEY_VAL}"
export CACHE_STORE="database"
export QUEUE_CONNECTION="sync"
export BROADCAST_CONNECTION="reverb"
export REVERB_APP_ID="${REVERB_APP_ID_VAL}"
export REVERB_APP_KEY="${REVERB_APP_KEY_VAL}"
export REVERB_APP_SECRET="${REVERB_APP_SECRET_VAL}"
export REVERB_SERVER_HOST="127.0.0.1"
export REVERB_SERVER_PORT="${REVERB_PORT}"
export REVERB_HOST="127.0.0.1"
export REVERB_PORT="${REVERB_PORT}"
export REVERB_SCHEME="http"
export REVERB_APP_ACCEPT_CLIENT_EVENTS_FROM="none"
export FLEET_STALE_AFTER="90s"
export FLEET_DOWN_AFTER="5m"
export FLEET_DOWN_FAILURES="3"
export LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE="60"
export LOGIN_RATE_LIMIT_IP_PER_MINUTE="60"
export OTEL_SDK_DISABLED="true"

(
  cd "${RUN_DIR}"
  "${BIN_DIR}/admin-api" migrate --force > "${LOGS_DIR}/api-migrate.log" 2>&1

  python3 - <<'PY' "${RUN_DIR}/api.sqlite" "${NETWORK_ID}" "${NODE_ID}"
import datetime, sqlite3, sys
db_path, net_id, node_id = sys.argv[1:]
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S+00:00")
conn = sqlite3.connect(db_path)
conn.execute(
    "INSERT INTO networks (id, name, authority_node, region, peers_count, created_at, updated_at) "
    "VALUES (?, ?, ?, ?, ?, ?, ?)",
    (net_id, "E2E Test Mesh", node_id, "local-e2e", 0, now, now),
)
conn.commit()
conn.close()
PY

  printf '%s\n' "${OP_PASS_VAL}" | "${BIN_DIR}/admin-api" operator:create \
    --handle "e2e-owner" \
    --role owner \
    --network "${NETWORK_ID}" \
    --password-stdin > "${LOGS_DIR}/api-operator-create.log" 2>&1

  PEERS_FILE="${RUN_DIR}/peers.json"
  (umask 077 && printf '%s\n' "${PEERS_JSON}" > "${PEERS_FILE}")
  printf '%s\n' "${DELEGATED_SEED_HEX}" | "${BIN_DIR}/admin-api" signer:import \
    --network "${NETWORK_ID}" \
    --role admin \
    --peers-file "${PEERS_FILE}" \
    --key-stdin > "${LOGS_DIR}/api-signer-import.log" 2>&1
  rm -f "${PEERS_FILE}"
)

unset DELEGATED_SEED_HEX PEERS_JSON SIGNER_MASTER_KEY_VAL

echo "[e2e] Starting Reverb server on 127.0.0.1:${REVERB_PORT}..."
(cd "${RUN_DIR}" && "${BIN_DIR}/admin-api" reverb:start --host 127.0.0.1 --port "${REVERB_PORT}" --debug > "${LOGS_DIR}/reverb.log" 2>&1) &
REVERB_PID=$!

python3 - <<'PY' "http://127.0.0.1:${REVERB_PORT}/up"
import sys, time, urllib.request
url = sys.argv[1]
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=1.0) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.15)
raise SystemExit("reverb:start /up did not become ready in time")
PY

echo "[e2e] Starting admin-api on 127.0.0.1:${API_PORT}..."
(cd "${RUN_DIR}" && "${BIN_DIR}/admin-api" serve --host 127.0.0.1 --port "${API_PORT}" > "${LOGS_DIR}/api.log" 2>&1) &
API_PID=$!

python3 - <<'PY' "http://127.0.0.1:${API_PORT}/up"
import sys, time, urllib.request
url = sys.argv[1]
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=1.0) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.15)
raise SystemExit("admin-api /up did not become ready in time")
PY

echo "[e2e] Starting Vite preview (live Admin UI) on 127.0.0.1:${UI_PORT}..."
(
  cd "${UI_DIR}"
  ./node_modules/.bin/vite preview \
    --outDir "${RUN_DIR}/ui-dist" \
    --host 127.0.0.1 \
    --port "${UI_PORT}" \
    --strictPort > "${LOGS_DIR}/ui.log" 2>&1
) &
UI_PID=$!

python3 - <<'PY' "http://127.0.0.1:${UI_PORT}/"
import sys, time, urllib.request
url = sys.argv[1]
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=1.0) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.15)
raise SystemExit("vite preview did not become ready in time")
PY

CHROMIUM_BIN="${CHROMIUM_BIN:-$(command -v chromium || command -v chromium-browser || command -v google-chrome || true)}"
if [[ -z "${CHROMIUM_BIN}" || ! -x "${CHROMIUM_BIN}" ]]; then
  echo "error: headless Chromium binary not found (set CHROMIUM_BIN)" >&2
  exit 1
fi

echo "[e2e] Starting headless Chromium on CDP port 127.0.0.1:${CDP_PORT}..."
"${CHROMIUM_BIN}" \
  --headless \
  --disable-gpu \
  --no-sandbox \
  --no-proxy-server \
  --disable-dev-shm-usage \
  --window-size=1440,960 \
  --user-data-dir="${RUN_DIR}/chromium-profile" \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port="${CDP_PORT}" \
  about:blank > "${LOGS_DIR}/chromium.log" 2>&1 &
CHROMIUM_PID=$!

python3 - <<'PY' "http://127.0.0.1:${CDP_PORT}/json/version"
import sys, time, urllib.request
url = sys.argv[1]
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=1.0) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.15)
raise SystemExit("headless Chromium CDP did not become ready in time")
PY

python3 - <<'PY' "${RUN_DIR}/e2e-config.json" "${UI_PORT}" "${API_PORT}" "${REVERB_PORT}" "${CDP_PORT}" "${NETWORK_ID}" "${NODE_ID}" "${OP_PASS_VAL}" "${BIN_DIR}/meshctl" "${MESHCTL_DIR}" "${SHOTS_DIR}" "${LOGS_DIR}"
import json, os, sys
out, ui_port, api_port, reverb_port, cdp_port, net_id, node_id, op_pass, meshctl_bin, meshctl_dir, shots_dir, logs_dir = sys.argv[1:]
cfg = {
    "ui_url": f"http://127.0.0.1:{ui_port}",
    "api_base_url": f"http://127.0.0.1:{api_port}/api/v1",
    "api_root_url": f"http://127.0.0.1:{api_port}",
    "reverb_port": int(reverb_port),
    "cdp_port": int(cdp_port),
    "network_id": net_id,
    "node_id": node_id,
    "operator_handle": "e2e-owner",
    "operator_password": op_pass,
    "meshctl_bin": meshctl_bin,
    "meshctl_state_dir": meshctl_dir,
    "shots_dir": shots_dir,
    "logs_dir": logs_dir,
}
with open(out, "w") as f:
    json.dump(cfg, f)
os.chmod(out, 0o600)
PY
unset OP_PASS_VAL

echo "[e2e] Running Chromium + API E2E verification scenarios..."
python3 "${SCRIPT_DIR}/verify_e2e.py" "${RUN_DIR}/e2e-config.json"
echo "[e2e] All live E2E scenarios passed. Artifacts stored in ${E2E_ROOT}"
