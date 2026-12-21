#!/usr/bin/env bash
# ha-chaos.sh - two-replica chaos test for MailHook.
#
# Starts TWO MailHook processes against ONE PostgreSQL database and ONE shared
# GreenMail IMAP account, then proves:
#   1. both replicas become ready and register the account;
#   2. exactly one replica owns the fenced IMAP work lease;
#   3. a delivered message is scanned exactly once;
#   4. after SIGKILL of the lease owner, the survivor takes the lease over
#      (new owner, higher fence) within the lease TTL;
#   5. a second message is scanned exactly once after takeover;
#   6. graceful shutdown of the survivor releases its leases immediately.
#
# Every assertion prints PASS or FAIL and the script exits non-zero on any
# failure. It cleans up its own processes and working directory (set
# HA_CHAOS_KEEP=1 to keep the logs for debugging).
#
# Requirements: Go toolchain, Docker, curl, jq, a PostgreSQL server, and
# GreenMail (the container is started automatically when missing).
#
# Do not run two instances of this script at the same time against the same
# database and IMAP account: they would steal each other's leases.
#
# Usage: scripts/ha-chaos.sh    (or: make ha-chaos)
#
# Environment overrides (all optional):
#   HA_CHAOS_DSN            PostgreSQL DSN shared by both replicas
#                           (default: postgres://mailhook:mailhook@127.0.0.1:55432/mailhook?sslmode=disable)
#   HA_CHAOS_PG_CONTAINER   container running psql for assertions (default: mailhook-pg)
#   HA_CHAOS_PG_USER        psql user (default: parsed from the DSN, else mailhook)
#   HA_CHAOS_PG_DB          psql database (default: parsed from the DSN, else mailhook)
#   HA_CHAOS_APP_DIR        source tree to build (default: <repo>/app)
#   HA_CHAOS_ACCOUNT        IMAP account name used by the test (default: ha-chaos)
#   HA_CHAOS_IMAP_HOST/PORT GreenMail IMAPS endpoint (default: 127.0.0.1:3993)
#   HA_CHAOS_IMAP_USER      IMAP login (default: user1@mailhook.test)
#   HA_CHAOS_IMAP_PASS      IMAP password (default: anything - GreenMail auth disabled)
#   HA_CHAOS_SMTP          GreenMail SMTP endpoint (default: 127.0.0.1:3025)
#   HA_CHAOS_PORT_1/2       HTTP listen ports (default: 8081/8082)
#   HA_CHAOS_READY_TIMEOUT  seconds to wait for /readyz (default: 180)
#   HA_CHAOS_SCAN_TIMEOUT   seconds to wait for a scan row (default: 120)
#   HA_CHAOS_TAKEOVER_TIMEOUT seconds to wait for lease takeover (default: 90)
#   HA_CHAOS_SHUTDOWN_TIMEOUT seconds to wait for graceful exit (default: 60)
#   HA_CHAOS_KEEP=1         keep the working directory (logs, data dirs)
set -Eeuo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
APP_DIR=${HA_CHAOS_APP_DIR:-$ROOT_DIR/app}

DSN=${HA_CHAOS_DSN:-postgres://mailhook:mailhook@127.0.0.1:55432/mailhook?sslmode=disable}
PG_CONTAINER=${HA_CHAOS_PG_CONTAINER:-mailhook-pg}

GREENMAIL_CONTAINER=${HA_CHAOS_GREENMAIL_CONTAINER:-mailhook-greenmail}
IMAP_HOST=${HA_CHAOS_IMAP_HOST:-127.0.0.1}
IMAP_PORT=${HA_CHAOS_IMAP_PORT:-3993}
IMAP_USER=${HA_CHAOS_IMAP_USER:-user1@mailhook.test}
IMAP_PASS=${HA_CHAOS_IMAP_PASS:-anything}
SMTP_ADDR=${HA_CHAOS_SMTP:-127.0.0.1:3025}

ACCOUNT_NAME=${HA_CHAOS_ACCOUNT:-ha-chaos}
PORT_1=${HA_CHAOS_PORT_1:-8081}
PORT_2=${HA_CHAOS_PORT_2:-8082}

READY_TIMEOUT=${HA_CHAOS_READY_TIMEOUT:-180}
SCAN_TIMEOUT=${HA_CHAOS_SCAN_TIMEOUT:-120}
TAKEOVER_TIMEOUT=${HA_CHAOS_TAKEOVER_TIMEOUT:-90}
SHUTDOWN_TIMEOUT=${HA_CHAOS_SHUTDOWN_TIMEOUT:-60}

ADMIN_USER=${HA_CHAOS_ADMIN_USER:-admin}
ADMIN_PASSWORD=${HA_CHAOS_ADMIN_PASSWORD:-chaos-admin-pw}
CSRF_SECRET=${HA_CHAOS_CSRF_SECRET:-}
# The at-rest key must be STABLE across runs: the shared database keeps rows
# encrypted with it (IMAP passwords, OAuth tokens). This is a public test key,
# never use it outside the chaos test.
DB_ENCRYPTION_KEY=${HA_CHAOS_DB_KEY:-a44319ba31cc2f363548fafd91e8de0d807dcc2daf48ed47226b92e1a242c412}

PASS_COUNT=0
FAIL_COUNT=0
WORK_DIR=""
REPLICA_PID=()

# ─── output helpers ─────────────────────────────────────────────────────────
section() { printf '\n== %s ==\n' "$*"; }
pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf 'FAIL  %s\n' "$*"; }

# check <description> <command...>: records the result but never aborts.
check() {
	local desc=$1
	shift
	if "$@"; then
		pass "$desc"
	else
		fail "$desc"
	fi
}

# ─── cleanup ───────────────────────────────────────────────────────────────
cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	local pid i
	for pid in "${REPLICA_PID[@]:-}"; do
		[[ -n $pid ]] || continue
		if kill -0 "$pid" 2>/dev/null; then
			kill -TERM "$pid" 2>/dev/null || true
		fi
	done
	for pid in "${REPLICA_PID[@]:-}"; do
		[[ -n $pid ]] || continue
		for ((i = 0; i < 60; i++)); do
			kill -0 "$pid" 2>/dev/null || break
			sleep 0.5
		done
		kill -KILL "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	# Best effort: do not leave this run's lease behind for the next run.
	if [[ -n $WORK_DIR ]] && command -v docker >/dev/null 2>&1; then
		psql_exec "delete from work_leases where name = 'imap:$ACCOUNT_NAME'" >/dev/null 2>&1 || true
	fi

	printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
	if ((FAIL_COUNT > 0)); then
		rc=1
	fi
	if [[ -n $WORK_DIR ]]; then
		if [[ ${HA_CHAOS_KEEP:-0} == 1 ]]; then
			printf 'kept working directory: %s\n' "$WORK_DIR"
		else
			rm -rf "$WORK_DIR"
		fi
	fi
	exit "$rc"
}
trap cleanup EXIT INT TERM

# ─── small utilities ───────────────────────────────────────────────────────
die() {
	fail "$*"
	exit 1
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

# psql_exec runs one SQL statement inside the PostgreSQL container (the DSN's
# host:port is only reachable from the host, not from inside the container).
psql_exec() {
	docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DB" -tAc "$1"
}

http_code() {
	curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$1" 2>/dev/null || true
}

port_listening() {
	(exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# parse_dsn extracts user and database from a URL-form PostgreSQL DSN.
parse_dsn() {
	DSN_USER=""
	DSN_DB=""
	local dsn=$1 rest userinfo
	if [[ $dsn =~ ^postgres(ql)?:// ]]; then
		rest=${dsn#*://}
		rest=${rest%%\?*}
		userinfo=""
		if [[ $rest == *@* ]]; then
			userinfo=${rest%%@*}
			rest=${rest#*@}
		fi
		DSN_DB=${rest#*/}
		DSN_DB=${DSN_DB%%/*}
		if [[ -n $userinfo ]]; then
			DSN_USER=${userinfo%%:*}
		fi
	fi
}

# bcrypt_hash prints a bcrypt hash of the password for MAILHOOK_ADMIN_PASSWORD_BCRYPT.
bcrypt_hash() {
	local pw=$1
	if command -v htpasswd >/dev/null 2>&1; then
		printf '%s\n' "$pw" | htpasswd -niBC 10 chaos | cut -d: -f2
	elif python3 -c 'import bcrypt' >/dev/null 2>&1; then
		printf '%s' "$pw" | python3 -c 'import bcrypt, sys; print(bcrypt.hashpw(sys.stdin.buffer.read(), bcrypt.gensalt(rounds=10)).decode())'
	elif command -v docker >/dev/null 2>&1; then
		printf '%s\n' "$pw" | docker run --rm -i httpd:2.4-alpine htpasswd -niBC 10 chaos | cut -d: -f2
	else
		return 1
	fi
}

# ─── preflight ─────────────────────────────────────────────────────────────
preflight() {
	section "preflight"
	need_cmd go
	need_cmd docker
	need_cmd curl
	need_cmd jq
	need_cmd openssl
	parse_dsn "$DSN"
	PG_USER=${HA_CHAOS_PG_USER:-${DSN_USER:-mailhook}}
	PG_DB=${HA_CHAOS_PG_DB:-${DSN_DB:-mailhook}}

	docker inspect "$PG_CONTAINER" >/dev/null 2>&1 ||
		die "PostgreSQL container '$PG_CONTAINER' not found (set HA_CHAOS_PG_CONTAINER)"

	psql_exec "select 1" >/dev/null ||
		die "cannot run psql in '$PG_CONTAINER' against database '$PG_DB'"
	pass "PostgreSQL reachable through container $PG_CONTAINER (database $PG_DB)"

	[[ -d $APP_DIR ]] || die "source tree not found: $APP_DIR"
	pass "source tree: $APP_DIR"

	for port in "$PORT_1" "$PORT_2"; do
		if port_listening "$port"; then
			die "port $port is already in use (set HA_CHAOS_PORT_1/HA_CHAOS_PORT_2)"
		fi
	done
	pass "HTTP ports $PORT_1 and $PORT_2 are free"

	ensure_greenmail
	pass "GreenMail is running (IMAPS $IMAP_HOST:$IMAP_PORT, SMTP $SMTP_ADDR)"
}

ensure_greenmail() {
	if docker ps --format '{{.Names}}' | grep -qx "$GREENMAIL_CONTAINER"; then
		return 0
	fi
	if docker ps -a --format '{{.Names}}' | grep -qx "$GREENMAIL_CONTAINER"; then
		docker start "$GREENMAIL_CONTAINER" >/dev/null
	else
		docker run -d --name "$GREENMAIL_CONTAINER" \
			-p 127.0.0.1:3025:3025 -p 127.0.0.1:3143:3143 -p 127.0.0.1:3993:3993 \
			-e GREENMAIL_OPTS='-Dgreenmail.setup.test.smtp -Dgreenmail.setup.test.imap -Dgreenmail.setup.test.imaps -Dgreenmail.auth.disabled -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.startup.timeout=15000' \
			greenmail/standalone:latest >/dev/null
	fi
	local i
	for ((i = 0; i < 60; i++)); do
		if port_listening "$IMAP_PORT" && port_listening "${SMTP_ADDR##*:}"; then
			return 0
		fi
		sleep 1
	done
	return 1
}

# ─── workspace ─────────────────────────────────────────────────────────────
prepare_workspace() {
	section "build"
	WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mailhook-ha-chaos.XXXXXX")
	mkdir -p "$WORK_DIR/bin" "$WORK_DIR/replica1/data" "$WORK_DIR/replica1/feeds" \
		"$WORK_DIR/replica2/data" "$WORK_DIR/replica2/feeds"

	( cd "$APP_DIR" && CGO_ENABLED=1 go build -tags "yara_static sqlite_fts5" -trimpath \
		-o "$WORK_DIR/bin/mailhook" . )
	pass "built mailhook from $APP_DIR"
	( cd "$APP_DIR" && go build -o "$WORK_DIR/bin/mailsim" ./cmd/mailsim )
	pass "built mailsim"

	local i dir
	for i in 1 2; do
		dir="$WORK_DIR/replica$i"
		cat >"$dir/config.yaml" <<EOF
accounts:
  - name: $ACCOUNT_NAME
    host: $IMAP_HOST
    port: $IMAP_PORT
    user: $IMAP_USER
    pass: $IMAP_PASS
    mailbox: INBOX
    quarantine: Quarantine
    tls_skip_verify: true
EOF
	done

	ADMIN_HASH=$(bcrypt_hash "$ADMIN_PASSWORD") ||
		die "cannot generate a bcrypt hash (install apache2-utils, python3-bcrypt or docker)"
	[[ -n $CSRF_SECRET ]] || CSRF_SECRET=$(openssl rand -hex 32)
	RUN_PREFIX="ha-chaos-$(date +%s)-$$"
	pass "generated per-run secrets and config for account '$ACCOUNT_NAME'"
}

# ─── replicas ─────────────────────────────────────────────────────────────
start_replica() {
	local idx=$1 port=$2 dir="$WORK_DIR/replica$1"
	local envs=(
		"MAILHOOK_LISTEN=127.0.0.1:$port"
		"MAILHOOK_DATA_DIR=$dir/data"
		"MAILHOOK_DB_PATH=$dir/data/mailhook.db"
		"MAILHOOK_FEEDS_CACHE_DIR=$dir/feeds"
		"MAILHOOK_CONFIG=$dir/config.yaml"
		"MAILHOOK_DB_DRIVER=postgres"
		"MAILHOOK_POSTGRES_DSN=$DSN"
		"MAILHOOK_ADMIN_USER=$ADMIN_USER"
		"MAILHOOK_ADMIN_PASSWORD_BCRYPT=$ADMIN_HASH"
		"MAILHOOK_CSRF_SECRET=$CSRF_SECRET"
		"MAILHOOK_DB_ENCRYPTION_KEY=$DB_ENCRYPTION_KEY"
		"MAILHOOK_YARA_RULES_DIR=$ROOT_DIR/rules/custom"
		"MAILHOOK_LOG_LEVEL=info"
		"MAILHOOK_LOG_FORMAT=text"
		# Cookies must work over plain HTTP on loopback for the API assertions.
		"MAILHOOK_INSECURE_COOKIES=true"
		# No scanners in this test: fail fast instead of dialing real hosts.
		"MAILHOOK_RSPAMD_URL=http://127.0.0.1:1"
		"MAILHOOK_CLAMAV_ADDR=127.0.0.1:1"
	)
	env "${envs[@]}" "$WORK_DIR/bin/mailhook" >"$dir/mailhook.log" 2>&1 &
	REPLICA_PID[idx]=$!
}

replica_alive() {
	local idx=$1
	kill -0 "${REPLICA_PID[idx]}" 2>/dev/null
}

show_logs() {
	local idx
	for idx in 1 2; do
		[[ -f $WORK_DIR/replica$idx/mailhook.log ]] || continue
		printf -- '--- replica%d log (tail) ---\n' "$idx"
		tail -n 20 "$WORK_DIR/replica$idx/mailhook.log"
	done
}

wait_ready() {
	local idx=$1 port=$2 i
	for ((i = 0; i < READY_TIMEOUT; i++)); do
		if [[ $(http_code "http://127.0.0.1:$port/readyz") == 200 ]]; then
			return 0
		fi
		replica_alive "$idx" || return 1
		sleep 1
	done
	return 1
}

login() {
	local port=$1 jar=$2
	curl -sS -o /dev/null -c "$jar" -X POST \
		--data-urlencode "username=$ADMIN_USER" \
		--data-urlencode "password=$ADMIN_PASSWORD" \
		"http://127.0.0.1:$port/login" || return 1
	grep -q mailhook_session "$jar"
}

account_running() {
	local port=$1 jar=$2
	curl -fsS -b "$jar" "http://127.0.0.1:$port/api/settings/accounts" |
		jq -e --arg n "$ACCOUNT_NAME" 'any(.[]; .name == $n and .running == true)' >/dev/null
}

# ─── lease helpers ────────────────────────────────────────────────────────
LEASE_NAME=""
lease_count() {
	psql_exec "select count(*) from work_leases where name = '$LEASE_NAME'"
}

lease_owner() {
	psql_exec "select owner from work_leases where name = '$LEASE_NAME' order by owner limit 1"
}

lease_fence() {
	psql_exec "select fence from work_leases where name = '$LEASE_NAME' order by owner limit 1"
}

lease_owner_pid() {
	local owner=$1
	if [[ $owner =~ :([0-9]+): ]]; then
		printf '%s' "${BASH_REMATCH[1]}"
	fi
}

# ─── message helpers ─────────────────────────────────────────────────────
send_message() {
	local tag=$1
	"$WORK_DIR/bin/mailsim" -smtp "$SMTP_ADDR" -to "$IMAP_USER" -n 1 \
		-seed "${RANDOM}${RANDOM}" -insecure \
		-subject-prefix "$RUN_PREFIX-$tag " >/dev/null 2>"$WORK_DIR/mailsim-$tag.log"
}

scan_message_id() {
	local tag=$1
	psql_exec "select message_id from scans where subject like '$RUN_PREFIX-$tag %' order by id desc limit 1"
}

# wait_scan <tag>: waits for the scan row of the message with that tag and
# echoes its message id.
wait_scan() {
	local tag=$1 i mid
	for ((i = 0; i < SCAN_TIMEOUT; i++)); do
		mid=$(scan_message_id "$tag")
		if [[ -n $mid ]]; then
			printf '%s' "$mid"
			return 0
		fi
		sleep 1
	done
	return 1
}

# assert_scanned_once <tag> <description>: exactly one scan row for the
# message id delivered under that tag.
assert_scanned_once() {
	local tag=$1 desc=$2 mid count
	if ! mid=$(wait_scan "$tag"); then
		fail "$desc (no scan row within ${SCAN_TIMEOUT}s)"
		return
	fi
	count=$(psql_exec "select count(*) from scans where message_id = '$mid'")
	if [[ $count == 1 ]]; then
		pass "$desc (message_id $mid, 1 scan row)"
	else
		fail "$desc (message_id $mid, $count scan rows)"
	fi
}

# ─── test phases ─────────────────────────────────────────────────────────
start_cluster() {
	section "start two replicas"
	psql_exec "delete from work_leases where name = 'imap:$ACCOUNT_NAME'" >/dev/null ||
		die "cannot clear stale leases for imap:$ACCOUNT_NAME"
	LEASE_NAME="imap:$ACCOUNT_NAME"
	start_replica 1 "$PORT_1"
	start_replica 2 "$PORT_2"
	pass "started replicas (pids ${REPLICA_PID[1]}, ${REPLICA_PID[2]})"

	if ! wait_ready 1 "$PORT_1"; then
		show_logs
		die "replica 1 did not become ready on :$PORT_1"
	fi
	pass "replica 1 is ready on :$PORT_1"
	if ! wait_ready 2 "$PORT_2"; then
		show_logs
		die "replica 2 did not become ready on :$PORT_2"
	fi
	pass "replica 2 is ready on :$PORT_2"
}

assert_account_registered() {
	section "account registration"
	local idx port jar
	for idx in 1 2; do
		port=$PORT_1
		[[ $idx == 1 ]] || port=$PORT_2
		jar="$WORK_DIR/replica$idx/cookies.txt"
		if ! login "$port" "$jar"; then
			fail "replica $idx: admin login on :$port"
			continue
		fi
		pass "replica $idx: admin login on :$port"
		check "replica $idx: account '$ACCOUNT_NAME' is running" account_running "$port" "$jar"
	done
}

assert_single_lease() {
	section "work lease ownership"
	local count owner pid
	count=$(lease_count)
	if [[ $count == 1 ]]; then
		pass "exactly one work lease row for $LEASE_NAME"
	else
		fail "expected exactly one work lease row for $LEASE_NAME, found $count"
	fi
	owner=$(lease_owner)
	pid=$(lease_owner_pid "$owner")
	if [[ $pid == "${REPLICA_PID[1]}" || $pid == "${REPLICA_PID[2]}" ]]; then
		pass "lease owner is one of the two replicas (pid $pid, fence $(lease_fence))"
	else
		fail "lease owner '$owner' is not one of the two replicas"
	fi
}

first_message() {
	section "scan while the cluster is healthy"
	if ! send_message msg1; then
		show_logs
		die "mailsim could not deliver the first message to $SMTP_ADDR"
	fi
	pass "delivered first message (tag msg1)"
	assert_scanned_once msg1 "first message scanned exactly once"
}

kill_lease_owner() {
	section "SIGKILL the lease owner"
	local owner fence pid victim survivor i new_owner new_fence
	owner=$(lease_owner)
	fence=$(lease_fence)
	pid=$(lease_owner_pid "$owner")
	if [[ $pid == "${REPLICA_PID[1]}" ]]; then
		victim=1
		survivor=2
	elif [[ $pid == "${REPLICA_PID[2]}" ]]; then
		victim=2
		survivor=1
	else
		die "lease owner pid '$pid' does not match a replica"
	fi
	SURVIVOR_IDX=$survivor
	OLD_OWNER=$owner
	OLD_FENCE=$fence
	kill -9 "$pid"
	wait "$pid" 2>/dev/null || true
	REPLICA_PID[victim]=""
	pass "SIGKILLed replica $victim (pid $pid, owner $owner)"

	for ((i = 0; i < TAKEOVER_TIMEOUT; i++)); do
		new_owner=$(lease_owner)
		new_fence=$(lease_fence)
		if [[ -n $new_owner && $new_owner != "$OLD_OWNER" && ${new_fence:-0} -gt $OLD_FENCE ]]; then
			pass "replica $survivor took over after ${i}s (fence $OLD_FENCE -> $new_fence)"
			if replica_alive "$survivor"; then
				pass "replica $survivor survived"
			else
				fail "replica $survivor is not running"
			fi
			return 0
		fi
		sleep 1
	done
	show_logs
	fail "no lease takeover within ${TAKEOVER_TIMEOUT}s (owner '$OLD_OWNER', fence $OLD_FENCE)"
	return 1
}

second_message() {
	section "scan after takeover"
	if ! send_message msg2; then
		show_logs
		die "mailsim could not deliver the second message to $SMTP_ADDR"
	fi
	pass "delivered second message (tag msg2)"
	assert_scanned_once msg2 "second message scanned exactly once after takeover"
}

graceful_shutdown() {
	section "graceful shutdown of the survivor"
	local survivor=$SURVIVOR_IDX pid rc i remaining
	pid=${REPLICA_PID[survivor]}
	kill -TERM "$pid"
	rc=0
	for ((i = 0; i < SHUTDOWN_TIMEOUT; i++)); do
		if ! kill -0 "$pid" 2>/dev/null; then
			break
		fi
		sleep 1
	done
	if kill -0 "$pid" 2>/dev/null; then
		fail "replica $survivor did not exit within ${SHUTDOWN_TIMEOUT}s"
		return
	fi
	wait "$pid" || rc=$?
	REPLICA_PID[survivor]=""
	if [[ $rc == 0 ]]; then
		pass "replica $survivor exited cleanly on SIGTERM"
	else
		fail "replica $survivor exited with status $rc on SIGTERM"
	fi
	remaining=$(lease_count)
	if [[ $remaining == 0 ]]; then
		pass "shutdown released every work lease for $LEASE_NAME"
	else
		fail "shutdown left $remaining work lease row(s) for $LEASE_NAME"
	fi
}

# ─── main ────────────────────────────────────────────────────────────────
preflight
prepare_workspace
start_cluster
assert_account_registered
assert_single_lease
first_message
if kill_lease_owner; then
	second_message
	graceful_shutdown
fi

section "result"
if ((FAIL_COUNT > 0)); then
	exit 1
fi
printf 'HA chaos test passed\n'
