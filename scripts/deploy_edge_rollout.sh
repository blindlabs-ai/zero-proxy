#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VERIFY_SCRIPT="$SCRIPT_DIR/verify_no_tls_reset.py"

HOST="blindlabs.ai"
PORT="443"
SNI=""
REQ_PATH="/"
STATIC_PATH=""
CONFIG_PATH="$REPO_ROOT/configs/example.conf"
TENANTS_DIR=""
BINARY_DEST="/usr/local/bin/zero-proxy"
SERVICE_NAME="zero-proxy"
PID_FILE=""
RELOAD_MODE="auto"
ADMIN_URL=""
READY_TIMEOUT_SECS="30"
CA_FILE=""
ALLOW_TLS12="0"
SKIP_TESTS="0"
DRY_RUN="0"

usage() {
    cat <<'EOF'
Usage: deploy_edge_rollout.sh [OPTIONS]

Zero-downtime rollout helper for zero-proxy:
  1. Runs local cargo test --release --offline and builds the release binary
  2. Validates main config syntax and tenant *.conf include directory
  3. Stages the new zero-proxy binary atomically (preserving .prev backup)
  4. Reloads via SIGHUP or systemd restart and gates on /readyz
  5. Runs verify_no_tls_reset.py post-rollout against --host/--port

Options:
  --host <host>             Target domain or IP for post-rollout verify (default: blindlabs.ai)
  --port <port>             Target TLS port (default: 443)
  --sni <host>              Optional TLS SNI override (defaults to --host)
  --path <path>             Primary HTTP path to probe (default: /)
  --static-path <path>      Static asset path for ETag/304 check (defaults to --path)
  --config <path>           Path to zero-proxy config file (default: configs/example.conf)
  --tenants-dir <dir>       Optional tenant drop-in *.conf directory to validate
  --binary-dest <path>      Target binary install path (default: /usr/local/bin/zero-proxy)
  --service <name>          Systemd service name (default: zero-proxy)
  --pid-file <path>         PID file for SIGHUP reload
  --reload-mode <mode>      auto | sighup | systemd (default: auto)
  --admin-url <url>         Admin listener base URL for /readyz gate (auto-detected if unset)
  --ready-timeout <secs>    Seconds to wait for /readyz=200 (default: 30)
  --ca-file <pem>           Optional CA/cert PEM passed to verify_no_tls_reset.py
  --allow-tls12             Allow TLS 1.2 in post-rollout check
  --skip-tests              Skip cargo test --release --offline (build binary only)
  --dry-run                 Validate tests, build, and config without staging/reloading
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host) HOST="$2"; shift 2 ;;
        --port) PORT="$2"; shift 2 ;;
        --sni) SNI="$2"; shift 2 ;;
        --path) REQ_PATH="$2"; shift 2 ;;
        --static-path) STATIC_PATH="$2"; shift 2 ;;
        --config) CONFIG_PATH="$2"; shift 2 ;;
        --tenants-dir) TENANTS_DIR="$2"; shift 2 ;;
        --binary-dest) BINARY_DEST="$2"; shift 2 ;;
        --service) SERVICE_NAME="$2"; shift 2 ;;
        --pid-file) PID_FILE="$2"; shift 2 ;;
        --reload-mode) RELOAD_MODE="$2"; shift 2 ;;
        --admin-url) ADMIN_URL="$2"; shift 2 ;;
        --ready-timeout) READY_TIMEOUT_SECS="$2"; shift 2 ;;
        --ca-file) CA_FILE="$2"; shift 2 ;;
        --allow-tls12) ALLOW_TLS12="1"; shift ;;
        --skip-tests) SKIP_TESTS="1"; shift ;;
        --dry-run) DRY_RUN="1"; shift ;;
        -h|--help) usage; exit 0 ;;
        *)
            echo "error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$RELOAD_MODE" in
    auto|sighup|systemd) ;;
    *)
        echo "error: --reload-mode must be auto, sighup, or systemd" >&2
        exit 2
        ;;
esac

if [[ ! -f "$VERIFY_SCRIPT" ]]; then
    echo "error: missing verifier script at $VERIFY_SCRIPT" >&2
    exit 1
fi

echo "[1/5] Verifying local release test suite and building zero-proxy..."
pushd "$REPO_ROOT" >/dev/null
if [[ "$SKIP_TESTS" -eq 0 ]]; then
    env -u RUSTFLAGS cargo test --release --offline
fi
env -u RUSTFLAGS cargo build --release --offline
popd >/dev/null

SRC_BIN="$REPO_ROOT/target/release/zero-proxy"
if [[ ! -x "$SRC_BIN" ]]; then
    echo "error: expected release binary at $SRC_BIN" >&2
    exit 1
fi
echo "[PASS] Release binary built: $SRC_BIN"

echo "[2/5] Validating configuration syntax ($CONFIG_PATH)..."
DETECTED_ADMIN_LISTEN="$(python3 - "$CONFIG_PATH" "$TENANTS_DIR" <<'PY'
import ipaddress
from pathlib import Path
import sys

config_path = Path(sys.argv[1])
tenants_arg = sys.argv[2].strip()

PREFIX_DIRECTIVES = (
    "include_dir",
    "host_rps",
    "static",
    "redirect",
    "path_redirect",
    "route_preserve",
    "route_max_body",
    "route_permissions_policy",
    "route_defer_first_byte",
    "route_max_inflight",
    "route",
)

KNOWN_KEYS = {
    "listen",
    "http_listen",
    "include_dir",
    "route",
    "upstream",
    "route_preserve",
    "route_max_body",
    "route_permissions_policy",
    "route_defer_first_byte",
    "route_max_inflight",
    "static",
    "redirect",
    "path_redirect",
    "cert_dir",
    "tls_cert",
    "tls_key",
    "tls_min_version",
    "blindbind_seed_file",
    "static_csp",
    "static_cors_prefix",
    "acme_domain",
    "acme_email",
    "acme_directory",
    "acme_ca_cert",
    "acme_renew_days",
    "acme_check_interval_secs",
    "max_body",
    "max_header_bytes",
    "header_timeout_ms",
    "idle_timeout_ms",
    "upstream_timeout_ms",
    "upstream_connect_timeout_ms",
    "stream_idle_timeout_ms",
    "max_request_duration_ms",
    "keepalive_idle_ms",
    "keepalive_max_requests",
    "drain_timeout_ms",
    "admin_listen",
    "trusted_proxies",
    "trusted_proxy",
    "lb_strategy",
    "health_check_path",
    "health_check_header",
    "health_check_interval_ms",
    "host_rps",
    "rps",
    "burst",
    "shards",
    "max_connections",
    "max_conns_per_ip",
    "max_headers",
}

def validate_socket_addr(raw: str, label: str) -> None:
    if raw.startswith("["):
        if "]:" not in raw:
            raise ValueError(f"invalid {label} socket addr: {raw!r}")
        host_part, port_part = raw[1:].split("]:", 1)
    else:
        if ":" not in raw:
            raise ValueError(f"invalid {label} socket addr: {raw!r}")
        host_part, port_part = raw.rsplit(":", 1)
    ipaddress.ip_address(host_part)
    port_num = int(port_part)
    if port_num < 0 or port_num > 65535:
        raise ValueError(f"invalid {label} port: {port_part!r}")

def parse_host_rps(spec: str, seen_hosts: set) -> None:
    if "=" not in spec:
        raise ValueError(f"host_rps must be <host>=<rps>[:<burst>], got {spec!r}")
    host_raw, rate_raw = spec.split("=", 1)
    host = host_raw.strip().lower()
    if not host or any(c.isspace() for c in host):
        raise ValueError(f"invalid host_rps hostname: {host_raw!r}")
    if host in seen_hosts:
        raise ValueError(f"duplicate host_rps entry for {host!r}")
    seen_hosts.add(host)
    if ":" in rate_raw:
        rps_s, burst_s = rate_raw.split(":", 1)
        rps = int(rps_s.strip())
        burst = int(burst_s.strip())
    else:
        rps = int(rate_raw.strip())
        burst = rps
    if rps <= 0 or burst <= 0:
        raise ValueError(f"host_rps rps/burst must be > 0, got {spec!r}")

def strip_directive_prefix(line: str, name: str):
    if not line.startswith(name):
        return None
    rest = line[len(name):]
    if not rest or not rest[0].isspace():
        return None
    val = rest.strip()
    if val.startswith("="):
        return None
    if not val:
        raise ValueError(f"directive {name} cannot have empty value")
    return val

def validate_file(path: Path, allow_include_dir: bool, seen_hosts: set):
    if not path.is_file():
        raise ValueError(f"config file does not exist or is not a regular file: {path}")
    raw_bytes = path.read_bytes()
    try:
        text = raw_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"config file must be 7-bit ASCII ({path}): {exc}") from exc

    include_dir_val = None
    admin_listen_val = None
    route_count = 0

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        matched_prefix = False
        for d in PREFIX_DIRECTIVES:
            val = strip_directive_prefix(line, d)
            if val is not None:
                matched_prefix = True
                if d == "include_dir":
                    if not allow_include_dir:
                        raise ValueError(f"{path}:{lineno}: nested include_dir is forbidden")
                    include_dir_val = val
                elif d == "host_rps":
                    parse_host_rps(val, seen_hosts)
                elif d in ("route", "route_preserve", "static"):
                    route_count += 1
                break
        if matched_prefix:
            continue
        if "=" not in line:
            raise ValueError(f"{path}:{lineno}: config line must be key=value or directive: {line!r}")
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not val:
            raise ValueError(f"{path}:{lineno}: config value for {key!r} cannot be empty")
        if key not in KNOWN_KEYS:
            raise ValueError(f"{path}:{lineno}: unknown config key {key!r}")
        if key == "include_dir":
            if not allow_include_dir:
                raise ValueError(f"{path}:{lineno}: nested include_dir is forbidden")
            include_dir_val = val
        elif key in ("listen", "http_listen"):
            validate_socket_addr(val, key)
        elif key == "admin_listen":
            validate_socket_addr(val, key)
            admin_listen_val = val
        elif key == "host_rps":
            parse_host_rps(val, seen_hosts)
        elif key in ("route", "upstream", "route_preserve", "static"):
            route_count += 1
        elif key == "tls_min_version" and val not in ("1.2", "1.3"):
            raise ValueError(f"{path}:{lineno}: tls_min_version must be 1.2 or 1.3")
        elif key == "lb_strategy" and val not in ("p2c_ewma", "round_robin", "ip_hash"):
            raise ValueError(f"{path}:{lineno}: invalid lb_strategy {val!r}")
    return include_dir_val, admin_listen_val, route_count

seen_hosts = set()
inc_from_cfg, admin_listen, main_routes = validate_file(config_path, True, seen_hosts)
tenant_dir = Path(tenants_arg) if tenants_arg else (Path(inc_from_cfg) if inc_from_cfg else None)
tenant_files = 0
tenant_routes = 0

if tenant_dir is not None:
    if tenant_dir.is_symlink():
        raise ValueError(f"tenants/include_dir must not be a symlink: {tenant_dir}")
    if not tenant_dir.is_dir():
        raise ValueError(f"tenants/include_dir does not exist or is not a directory: {tenant_dir}")
    for entry in sorted(tenant_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        if entry.is_symlink():
            raise ValueError(f"symlink forbidden in tenants dir: {entry}")
        if not entry.name.endswith(".conf"):
            continue
        if not entry.is_file():
            raise ValueError(f"non-regular .conf entry forbidden in tenants dir: {entry}")
        _, _, t_routes = validate_file(entry, False, seen_hosts)
        tenant_files += 1
        tenant_routes += t_routes

print(
    f"VALID routes={main_routes + tenant_routes} tenant_files={tenant_files} "
    f"admin_listen={admin_listen or ''}",
    file=sys.stderr,
)
print(admin_listen or "")
PY
)"
echo "[PASS] Config validation succeeded"

if [[ -z "$ADMIN_URL" && -n "$DETECTED_ADMIN_LISTEN" ]]; then
    ADMIN_HOST="${DETECTED_ADMIN_LISTEN%:*}"
    ADMIN_PORT="${DETECTED_ADMIN_LISTEN##*:}"
    if [[ "$ADMIN_HOST" == "0.0.0.0" ]]; then
        ADMIN_HOST="127.0.0.1"
    elif [[ "$ADMIN_HOST" == "[::]" || "$ADMIN_HOST" == "::" ]]; then
        ADMIN_HOST="[::1]"
    fi
    if [[ "$ADMIN_PORT" != "0" ]]; then
        ADMIN_URL="http://${ADMIN_HOST}:${ADMIN_PORT}"
    fi
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Would stage $SRC_BIN -> $BINARY_DEST (atomic rename)"
    echo "[DRY-RUN] Would reload service=$SERVICE_NAME mode=$RELOAD_MODE admin_url=${ADMIN_URL:-none}"
    echo "[DRY-RUN] Would run $VERIFY_SCRIPT --host $HOST --port $PORT"
    exit 0
fi

echo "[3/5] Staging new binary atomically to $BINARY_DEST..."
DEST_DIR="$(dirname "$BINARY_DEST")"
mkdir -p "$DEST_DIR"
STAGE_BIN="${BINARY_DEST}.staging.$$"
PREV_BIN="${BINARY_DEST}.prev"

cleanup_stage() {
    rm -f "$STAGE_BIN" 2>/dev/null || true
}
trap cleanup_stage EXIT

install -m 0755 "$SRC_BIN" "$STAGE_BIN"
if [[ -f "$BINARY_DEST" ]]; then
    cp -p "$BINARY_DEST" "$PREV_BIN"
fi
mv -f "$STAGE_BIN" "$BINARY_DEST"
echo "[PASS] Atomically staged $BINARY_DEST (backup: $PREV_BIN)"

echo "[4/5] Reloading zero-proxy (mode=$RELOAD_MODE)..."
find_pid() {
    if [[ -n "$PID_FILE" && -f "$PID_FILE" ]]; then
        tr -d '[:space:]' < "$PID_FILE"
        return 0
    fi
    pgrep -x zero-proxy | head -n 1 || true
}

case "$RELOAD_MODE" in
    sighup)
        TARGET_PID="$(find_pid)"
        if [[ -z "$TARGET_PID" ]]; then
            echo "error: no running zero-proxy PID found for SIGHUP" >&2
            exit 1
        fi
        kill -HUP "$TARGET_PID"
        echo "[PASS] Sent SIGHUP to PID $TARGET_PID"
        ;;
    systemd)
        systemctl restart "$SERVICE_NAME"
        echo "[PASS] Restarted systemd unit $SERVICE_NAME"
        ;;
    auto)
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME"; then
            systemctl restart "$SERVICE_NAME"
            echo "[PASS] Restarted active systemd unit $SERVICE_NAME"
        else
            TARGET_PID="$(find_pid)"
            if [[ -z "$TARGET_PID" ]]; then
                echo "error: neither active systemd unit '$SERVICE_NAME' nor running zero-proxy PID found" >&2
                exit 1
            fi
            kill -HUP "$TARGET_PID"
            echo "[PASS] Sent SIGHUP to PID $TARGET_PID"
        fi
        ;;
esac

if [[ -n "$ADMIN_URL" ]]; then
    echo "Waiting for /readyz health gate at ${ADMIN_URL%/}/readyz (timeout=${READY_TIMEOUT_SECS}s)..."
    python3 - "${ADMIN_URL%/}/readyz" "$READY_TIMEOUT_SECS" <<'PY'
import sys
import time
import urllib.error
import urllib.request

url = sys.argv[1]
timeout_s = float(sys.argv[2])
deadline = time.monotonic() + timeout_s
last_err = "not checked"

while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=2.0) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status == 200 and '"ready":true' in body:
                print(f"[PASS] Health gate ready: {url} -> 200 {body.strip()}")
                sys.exit(0)
            last_err = f"HTTP {resp.status}: {body.strip()}"
    except Exception as exc:  # noqa: BLE001
        last_err = f"{type(exc).__name__}: {exc}"
    time.sleep(0.2)

print(f"[FAIL] Health gate timed out after {timeout_s}s ({last_err})", file=sys.stderr)
sys.exit(1)
PY
else
    echo "[WARN] No --admin-url or admin_listen configured; skipping /readyz HTTP poll"
fi

echo "[5/5] Running post-rollout live TLS reset & Keep-Alive/304 verifier..."
VERIFY_CMD=(python3 "$VERIFY_SCRIPT" --host "$HOST" --port "$PORT" --path "$REQ_PATH")
if [[ -n "$SNI" ]]; then
    VERIFY_CMD+=(--sni "$SNI")
fi
if [[ -n "$STATIC_PATH" ]]; then
    VERIFY_CMD+=(--static-path "$STATIC_PATH")
fi
if [[ -n "$CA_FILE" ]]; then
    VERIFY_CMD+=(--ca-file "$CA_FILE")
fi
if [[ "$ALLOW_TLS12" -eq 1 ]]; then
    VERIFY_CMD+=(--allow-tls12)
fi

if ! "${VERIFY_CMD[@]}"; then
    echo "[FAIL] Post-rollout verification failed! Previous binary backup preserved at: $PREV_BIN" >&2
    exit 1
fi

echo "ROLLOUT COMPLETE: zero-proxy verified live with 0 TLS resets."
