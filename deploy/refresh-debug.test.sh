#!/usr/bin/env bash
#
# Tests for deploy/refresh-debug.sh against a local fixture: ssh runs commands
# on this machine, and systemctl/journalctl are fakes keeping their state in a
# temp directory. The fake service logs the startup marker only when it is
# restarted with DEBUG_REFRESH_LOG=1 in its drop-in.
#
# Usage: ./deploy/refresh-debug.test.sh
#
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SCRIPT=$HERE/refresh-debug.sh
T=$(mktemp -d)
trap '[ -n "${KEEP_T:-}" ] || rm -rf "$T"' EXIT

PASS=0 FAIL=0
ok() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
bad() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# --- Shims --------------------------------------------------------------------
cat >"$T/ssh" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do
	case $1 in
	-o) shift 2 ;;
	*) break ;;
	esac
done
[ "${SHIM_SSH_FAIL:-0}" = 1 ] && exit 255
shift # host
exec bash -c "$*"
EOF

cat >"$T/systemctl" <<'EOF'
#!/usr/bin/env bash
# State: $STATE/dropin (drop-in content), $STATE/running_env, $STATE/restarts,
# $STATE/journal. "show -p Environment" reflects the drop-in, as systemd does
# after the daemon-reload that "edit" performs.
S=$STATE
case $1 in
--version) echo "systemd ${SHIM_SYSTEMD_VERSION:-257} (257.9)" ;;
cat) [ "$2" = identity ] || exit 1; echo "# /etc/systemd/system/identity.service" ;;
show) sed -n 's/^Environment=//p' "$S/dropin" 2>/dev/null || true ;;
edit)
	[ "${SHIM_EDIT_FAIL:-0}" = 1 ] && exit 1
	echo "$*" >"$S/edit-args"
	cat >"$S/dropin"
	;;
restart)
	echo x >>"$S/restarts"
	[ "${SHIM_RESTART_FAIL:-0}" = 1 ] && exit 1
	if grep -q 'DEBUG_REFRESH_LOG=1' "$S/dropin" 2>/dev/null && [ "${SHIM_OLD_BUILD:-0}" != 1 ]; then
		echo "DEBUG_REFRESH_LOG on: logging every refresh-token rotation" >>"$S/journal"
	else
		echo "listening on :8181" >>"$S/journal"
	fi
	;;
is-active) [ "${SHIM_INACTIVE:-0}" != 1 ] ;;
*) echo "fake systemctl: unexpected $*" >&2; exit 1 ;;
esac
EOF

cat >"$T/journalctl" <<'EOF'
#!/usr/bin/env bash
# Only what was logged since the last restart.
tail -n 1 "$STATE/journal" 2>/dev/null || true
EOF
chmod +x "$T/ssh" "$T/systemctl" "$T/journalctl"

export IDENTITY_SSH=$T/ssh IDENTITY_SYSTEMCTL=$T/systemctl IDENTITY_JOURNALCTL=$T/journalctl

fresh() { export STATE=$T/state-$1; rm -rf "$STATE"; mkdir -p "$STATE"; }
run() { "$SCRIPT" "$@" host >"$T/out" 2>&1; }
restarts() { [ -f "$STATE/restarts" ] && wc -l <"$STATE/restarts" | tr -d ' ' || echo 0; }

echo "== status and --check change nothing"
fresh status
check "status succeeds" "run status"
check "status reports off" "grep -q 'refresh debug log is off' $T/out"
check "--check on succeeds" "run --check on"
check "--check shows the plan" "grep -q 'Environment=DEBUG_REFRESH_LOG=1' $T/out"
check "--check wrote nothing" "[ ! -f $STATE/dropin ] && [ \$(restarts) = 0 ]"

echo "== on"
fresh on
check "on --yes succeeds" "run --yes on"
check "drop-in sets the flag" "grep -qx 'Environment=DEBUG_REFRESH_LOG=1' $STATE/dropin"
check "drop-in is runtime, named debug-refresh" "grep -q -- '--runtime --stdin --drop-in=debug-refresh identity' $STATE/edit-args"
check "restarted once" "[ \$(restarts) = 1 ]"
check "verified the startup line" "grep -q 'startup logged' $T/out"
check "status now reports on" "run status && grep -q 'refresh debug log is on' $T/out"

echo "== idempotent"
check "on again succeeds" "run --yes on"
check "says already on" "grep -q 'Already on' $T/out"
check "no second restart" "[ \$(restarts) = 1 ]"

echo "== off"
check "off --yes succeeds" "run --yes off"
check "drop-in clears the flag" "grep -qx 'Environment=DEBUG_REFRESH_LOG=0' $STATE/dropin"
check "restarted again" "[ \$(restarts) = 2 ]"
check "off again is a no-op" "run --yes off && grep -q 'Already off' $T/out && [ \$(restarts) = 2 ]"

echo "== prompt"
fresh prompt
check "declining aborts" "! (echo n | $SCRIPT on host >$T/out 2>&1)"
check "declining changed nothing" "[ ! -f $STATE/dropin ] && [ \$(restarts) = 0 ]"
check "accepting applies" "echo y | $SCRIPT on host >$T/out 2>&1 && [ \$(restarts) = 1 ]"

echo "== failures"
fresh ssh
check "unreachable host fails" "! SHIM_SSH_FAIL=1 run status"
check "...saying so" "grep -q 'cannot ssh' $T/out"
fresh old-systemd
check "systemd < 256 is refused" "! SHIM_SYSTEMD_VERSION=255 run --yes on"
check "...before writing anything" "[ ! -f $STATE/dropin ]"
fresh edit
check "failed drop-in write fails" "! SHIM_EDIT_FAIL=1 run --yes on"
check "...without restarting" "[ \$(restarts) = 0 ]"
fresh old-build
check "a build without the flag is caught" "! SHIM_OLD_BUILD=1 run --yes on"
check "...naming the likely cause" "grep -q 'older than the flag' $T/out"
fresh inactive
check "a service that does not come back fails" "! SHIM_INACTIVE=1 run --yes on"
check "bad usage exits 2" "set +e; $SCRIPT bogus host >/dev/null 2>&1; [ \$? = 2 ]"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
