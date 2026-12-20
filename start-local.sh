#!/usr/bin/env bash
# One-command local start for ARTEX (no Docker).
#
#   ./start-local.sh              build the binary if missing, start in the background
#   ./start-local.sh --rebuild    rebuild the embedded frontend and the binary first
#   ./start-local.sh --foreground run in the foreground (Ctrl-C stops it)
#   ./start-local.sh --restart    stop a running instance, then start again
#   ./start-local.sh --stop       stop the instance started by this script
#
# The script reads config.json (or ARTEX_CONFIG), checks PostgreSQL, builds the
# embedded single binary when needed, starts artex on 127.0.0.1:8787 and waits
# for /api/health. Override with ARTEX_ADDR, ARTEX_PROXY, ARTEX_LOG,
# ARTEX_PIDFILE or ARTEX_SANDBOX.
#
# Local runs default to ARTEX_SANDBOX=off: tasks execute on the host instead of
# in per-task containers. That is a deliberate dev convenience and is logged as
# a degraded security mode. Use the Docker Compose stack for real targets.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

ADDR="${ARTEX_ADDR:-127.0.0.1:8787}"
PROXY="${ARTEX_PROXY:-127.0.0.1:8788}"
LOG="${ARTEX_LOG:-data/artex.log}"
PIDFILE="${ARTEX_PIDFILE:-data/artex.pid}"
BUILD_LOG="${ARTEX_BUILD_LOG:-data/build.log}"
CONFIG="${ARTEX_CONFIG:-config.json}"
MODE=start
REBUILD=0
FOREGROUND=0

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
Usage: ./start-local.sh [--rebuild] [--foreground] [--restart] [--stop]

  --rebuild      rebuild web/out and ./artex (embedded frontend) before start
  --foreground   run in the foreground instead of backgrounding with a pidfile
  --restart      stop the running instance, then start it again
  --stop         stop the instance (pidfile first, then a matching artex process)
  -h, --help     show this help

Environment:
  ARTEX_ADDR     listen address (default 127.0.0.1:8787)
  ARTEX_PROXY    traffic proxy address (default 127.0.0.1:8788)
  ARTEX_SANDBOX  sandbox mode for local tasks (default off; use required with a runner)
  ARTEX_CONFIG   config file (default config.json)
EOF
}

for arg in "$@"; do
	case "$arg" in
		--rebuild) REBUILD=1 ;;
		--foreground|-f) FOREGROUND=1 ;;
		--restart) MODE=restart ;;
		--stop) MODE=stop ;;
		--help|-h) usage; exit 0 ;;
		*) echo "unknown option: $arg" >&2; usage; exit 2 ;;
	esac
done

host_of() { local a="$1"; printf '%s' "${a%:*}"; }
port_of() { local a="$1"; printf '%s' "${a##*:}"; }
connect_host() {
	case "$(host_of "$ADDR")" in
		""|0.0.0.0|'::'|'[::]') echo 127.0.0.1 ;;
		*) host_of "$ADDR" ;;
	esac
}
URL="http://$(connect_host):$(port_of "$ADDR")"

mkdir -p data

# --- stop / restart ---------------------------------------------------------
find_pid() {
	if [ -f "$PIDFILE" ]; then
		local pid
		pid="$(cat "$PIDFILE" 2>/dev/null || true)"
		if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
			printf '%s' "$pid"
			return 0
		fi
	fi
	if command -v pgrep >/dev/null 2>&1; then
		pgrep -f "artex .*-addr ${ADDR}" 2>/dev/null | head -n 1 || true
	fi
}

stop_server() {
	local pid
	pid="$(find_pid)"
	if [ -z "$pid" ]; then
		rm -f "$PIDFILE"
		warn "ARTEX is not running on ${ADDR}"
		return 0
	fi
	info "stopping ARTEX (pid ${pid})..."
	kill -TERM "$pid" 2>/dev/null || true
	for _ in $(seq 1 20); do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.5
	done
	if kill -0 "$pid" 2>/dev/null; then
		warn "process did not exit after 10s; sending SIGKILL"
		kill -KILL "$pid" 2>/dev/null || true
	fi
	rm -f "$PIDFILE"
	ok "stopped"
}

if [ "$MODE" = stop ]; then
	stop_server
	exit 0
fi
if [ "$MODE" = restart ]; then
	stop_server
fi

# --- config + PostgreSQL ----------------------------------------------------
[ -f "$CONFIG" ] || die "$CONFIG not found. Run ./install.sh (option 2) or copy config.example.json to config.json and fill in the database fields."

# pg_bindir prints the directory holding initdb/pg_ctl/psql, or nothing.
pg_bindir() {
	local d
	if command -v pg_config >/dev/null 2>&1; then
		d="$(pg_config --bindir 2>/dev/null || true)"
		[ -x "$d/initdb" ] && { printf '%s' "$d"; return 0; }
	fi
	for d in /usr/lib/postgresql/*/bin /usr/pgsql-*/bin /opt/homebrew/opt/postgresql*/bin /usr/local/opt/postgresql*/bin; do
		[ -x "$d/initdb" ] && { printf '%s' "$d"; return 0; }
	done
	return 1
}

# ensure_local_pg starts a user-owned PostgreSQL cluster in data/pg and makes
# sure the configured role/database exist. It only touches clusters it created
# itself: a system cluster (needs root) is reported, never modified.
ensure_local_pg() {
	local bindir pgdata="${ARTEX_PGDATA:-data/pg}" log="${ARTEX_PG_LOG:-data/pg.log}" port="$1" host="$2"
	bindir="$(pg_bindir)" || return 1
	if [ ! -f "$pgdata/PG_VERSION" ]; then
		info "creating a local PostgreSQL cluster in ${pgdata}..."
		mkdir -p "$pgdata"
		"$bindir/initdb" -D "$pgdata" -U postgres --auth-local=trust --auth-host=scram-sha-256 -E UTF8 >"$log" 2>&1 \
			|| { tail -n 20 "$log" >&2; return 1; }
	fi
	if ! "$bindir/pg_ctl" -D "$pgdata" status >/dev/null 2>&1; then
		info "starting local PostgreSQL on ${host}:${port}..."
		"$bindir/pg_ctl" -D "$pgdata" -l "$log" -o "-p ${port} -k /tmp -c listen_addresses=${host}" start >/dev/null 2>&1 \
			|| { tail -n 20 "$log" >&2; return 1; }
	fi
	for _ in $(seq 1 20); do
		"$bindir/pg_isready" -h "$host" -p "$port" >/dev/null 2>&1 && break
		sleep 0.5
	done
	# Role and database are created over the local socket (trust auth); the
	# application still connects with the password from config.json.
	local user pass dbname
	read -r user pass dbname < <(python3 - "$CONFIG" <<'PY'
import json, sys, urllib.parse
db = (json.load(open(sys.argv[1], encoding="utf-8")).get("database") or {})
dsn = (db.get("dsn") or "").strip()
if dsn:
    u = urllib.parse.urlparse(dsn)
    print(u.username or "artex", u.password or "", (u.path or "/artex").lstrip("/") or "artex")
else:
    print(db.get("user") or "artex", db.get("password") or "", db.get("dbname") or "artex")
PY
	)
	local psql=("$bindir/psql" -h /tmp -p "$port" -U postgres -d postgres -v ON_ERROR_STOP=1 -qtA)
	"${psql[@]}" -c "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='${user}') THEN CREATE ROLE \"${user}\" LOGIN PASSWORD '${pass}'; ELSE ALTER ROLE \"${user}\" WITH LOGIN PASSWORD '${pass}'; END IF; END \$\$;" >/dev/null \
		|| return 1
	if [ "$("${psql[@]}" -c "SELECT 1 FROM pg_database WHERE datname='${dbname}'")" != 1 ]; then
		"${psql[@]}" -c "CREATE DATABASE \"${dbname}\" OWNER \"${user}\"" >/dev/null || return 1
	fi
	return 0
}

db_check="$(python3 - "$CONFIG" <<'PY'
import json, socket, sys, urllib.parse

try:
    with open(sys.argv[1], encoding="utf-8") as f:
        cfg = json.load(f)
except Exception as exc:
    print("bad|" + str(exc))
    raise SystemExit

db = cfg.get("database") or {}
dsn = (db.get("dsn") or "").strip()
if dsn:
    u = urllib.parse.urlparse(dsn)
    host, port = u.hostname or "127.0.0.1", u.port or 5432
else:
    host = db.get("host") or "127.0.0.1"
    try:
        port = int(db.get("port") or 5432)
    except (TypeError, ValueError):
        port = 5432
try:
    sock = socket.create_connection((host, port), timeout=2)
    sock.close()
    print("ok|%s|%s" % (host, port))
except OSError as exc:
    print("down|%s|%s|%s" % (host, port, exc))
PY
)"
IFS='|' read -r db_state db_host db_port db_msg <<<"$db_check"
case "$db_state" in
	ok) ok "PostgreSQL reachable at ${db_host}:${db_port}" ;;
	down)
		warn "PostgreSQL is not reachable at ${db_host}:${db_port} (${db_msg})"
		if ensure_local_pg "$db_port" "$db_host"; then
			ok "local PostgreSQL ready at ${db_host}:${db_port}"
		else
			die "start PostgreSQL first, e.g. 'sudo systemctl start postgresql' (or 'pg_ctlcluster <version> main start'), then retry"
		fi
		;;
	*)
		die "could not read the database settings from ${CONFIG}: ${db_msg:-unknown error}"
		;;
esac

# --- build ------------------------------------------------------------------
if [ "$REBUILD" = 1 ] || [ ! -x ./artex ]; then
	command -v go >/dev/null 2>&1 || die "Go not found; install Go >= 1.26 first: https://go.dev/dl/"
	mkdir -p data
	info "building ARTEX (log: ${BUILD_LOG})..."
	if command -v npm >/dev/null 2>&1; then
		if [ ! -d web/node_modules ]; then
			info "installing frontend dependencies..."
			if ! (cd web && npm ci --ignore-scripts) >>"$BUILD_LOG" 2>&1; then
				tail -n 40 "$BUILD_LOG" >&2 || true
				die "npm ci failed (see ${BUILD_LOG})"
			fi
		fi
		if ! (cd web && npm run build:static) >>"$BUILD_LOG" 2>&1; then
			tail -n 40 "$BUILD_LOG" >&2 || true
			die "frontend build failed (see ${BUILD_LOG})"
		fi
		rm -rf server/webui/dist
		mkdir -p server/webui/dist
		cp -r web/out/. server/webui/dist/
		if ! CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex >>"$BUILD_LOG" 2>&1; then
			tail -n 40 "$BUILD_LOG" >&2 || true
			die "Go build failed (see ${BUILD_LOG})"
		fi
	else
		warn "npm not found: building the backend without the embedded frontend (use 'cd web && npm run dev' for the UI)"
		if ! CGO_ENABLED=0 go build -trimpath -o artex ./cmd/artex >>"$BUILD_LOG" 2>&1; then
			tail -n 40 "$BUILD_LOG" >&2 || true
			die "Go build failed (see ${BUILD_LOG})"
		fi
	fi
	ok "build complete: ./artex"
else
	if [ -d web/src ] && [ -n "$(find web/src web/public -type f -newer artex -print -quit 2>/dev/null || true)" ]; then
		warn "frontend sources are newer than ./artex; run ./start-local.sh --rebuild to include them"
	fi
fi

# --- already running? -------------------------------------------------------
pid="$(find_pid)"
if [ -n "$pid" ]; then
	ok "ARTEX is already running (pid ${pid}) at ${URL}"
	printf '  log:  %s\n  stop: ./start-local.sh --stop\n' "$LOG"
	exit 0
fi

if python3 - "$(host_of "$ADDR")" "$(port_of "$ADDR")" <<'PY'
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1)
    s.close()
except OSError:
    raise SystemExit(1)
raise SystemExit(0)
PY
then
	die "${ADDR} is already in use by another process; stop it or set ARTEX_ADDR"
fi

# --- start ------------------------------------------------------------------
SANDBOX="${ARTEX_SANDBOX:-off}"
args=(-addr "$ADDR" -proxy "$PROXY")
if [ "$(id -u)" -ne 0 ]; then
	args+=(-dev-insecure-no-isolation)
fi
if [ "$SANDBOX" = off ]; then
	warn "ARTEX_SANDBOX=off: agent commands run on the host without the task sandbox (local dev mode)"
fi

if [ "$FOREGROUND" = 1 ]; then
	info "starting ARTEX at ${URL} (Ctrl-C to stop)"
	exec env ARTEX_SANDBOX="$SANDBOX" ./artex "${args[@]}"
fi

info "starting ARTEX in the background..."
nohup env ARTEX_SANDBOX="$SANDBOX" ./artex "${args[@]}" >>"$LOG" 2>&1 &
pid=$!
echo "$pid" >"$PIDFILE"

health_ok=0
for _ in $(seq 1 30); do
	if ! kill -0 "$pid" 2>/dev/null; then
		tail -n 40 "$LOG" >&2 || true
		rm -f "$PIDFILE"
		die "ARTEX exited during startup (see ${LOG})"
	fi
	if command -v curl >/dev/null 2>&1; then
		if curl --noproxy '*' -fsS "${URL}/api/health" 2>/dev/null | grep -q '"ok":true'; then
			health_ok=1
			break
		fi
	fi
	sleep 1
done
if [ "$health_ok" -ne 1 ]; then
	tail -n 40 "$LOG" >&2 || true
	die "ARTEX did not become healthy at ${URL}/api/health (see ${LOG})"
fi

ok "ARTEX is running at ${URL} (pid ${pid})"
printf '  log:  %s\n  stop: ./start-local.sh --stop\n' "$LOG"

if command -v curl >/dev/null 2>&1; then
	status="$(curl --noproxy '*' -fsS "${URL}/api/auth/status" 2>/dev/null || true)"
	if printf '%s' "$status" | grep -q '"initialized":false'; then
		printf '  first run: open %s/setup and paste the setup token from the log:\n' "$URL"
		grep -i "setup token" "$LOG" | tail -n 1 || true
	fi
fi
