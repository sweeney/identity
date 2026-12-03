#!/usr/bin/env bash
#
# Turn identity's refresh debug log (DEBUG_REFRESH_LOG) on or off on a host.
#
# With it on, every refresh-token rotation and every refused reuse writes one
# journal line quoting the last six characters of the tokens involved, so a
# refusal can be matched to the success that spent the token
# (docs/deployment.md, "Debugging from the journal").
#
# The flag is set in a *runtime* systemd drop-in
# (/run/systemd/system/identity.service.d/debug-refresh.conf), written with the
# passwordless `sudo systemctl` the deploy user already has. /etc/identity/env
# is not touched, and a reboot turns the flag off again by itself.
#
# Usage:
#   ./deploy/refresh-debug.sh [--check] [--yes] on|off|status user@host
#
#   status   report whether the running service has the flag; changes nothing
#   on|off   write the drop-in and restart identity (a restart of about a
#            second: in-flight requests fail and in-memory rate-limit counters
#            reset). Does nothing if the service is already in that state.
#   --check  verify preconditions and say what would happen; changes nothing
#   --yes    do not ask before restarting
#
set -euo pipefail

SSH=${IDENTITY_SSH:-ssh}
SYSTEMCTL=${IDENTITY_SYSTEMCTL:-sudo -n systemctl}
JOURNALCTL=${IDENTITY_JOURNALCTL:-sudo -n journalctl}
UNIT=identity
DROPIN=debug-refresh
MARKER="DEBUG_REFRESH_LOG on"

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '/^# Usage:/,/^#   --yes/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

CHECK=0 YES=0 ACTION="" REMOTE=""
while [ $# -gt 0 ]; do
	case $1 in
	--check) CHECK=1 ;;
	--yes) YES=1 ;;
	-h | --help) usage ;;
	on | off | status) [ -z "$ACTION" ] || usage; ACTION=$1 ;;
	-*) echo "unknown option: $1" >&2; usage ;;
	*) [ -z "$REMOTE" ] || usage; REMOTE=$1 ;;
	esac
	shift
done
[ -n "$ACTION" ] && [ -n "$REMOTE" ] || usage

remote() { $SSH -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE" "$@"; }

# --- Preconditions ------------------------------------------------------------
echo "=== Checking $REMOTE ==="
remote true 2>/dev/null || die "cannot ssh to $REMOTE without a password prompt"
VERSION=$(remote "$SYSTEMCTL --version" 2>/dev/null | awk 'NR==1 {print $2}') ||
	die "'$SYSTEMCTL' does not run without a password on $REMOTE"
[ -n "$VERSION" ] || die "could not read the systemd version on $REMOTE"
[ "$VERSION" -ge 256 ] 2>/dev/null || die "systemd $VERSION on $REMOTE; 'systemctl edit --stdin' needs 256 or later"
remote "$SYSTEMCTL cat $UNIT" >/dev/null 2>&1 || die "unit $UNIT not found on $REMOTE"
echo "  ✓ ssh, passwordless systemctl, systemd $VERSION, unit $UNIT"

current() { # prints on|off for the flag the unit will start with
	local env
	env=$(remote "$SYSTEMCTL show $UNIT -p Environment --value") || die "could not read $UNIT's environment"
	case " $env " in
	*" DEBUG_REFRESH_LOG=1 "* | *" DEBUG_REFRESH_LOG=true "*) echo on ;;
	*) echo off ;;
	esac
}
NOW=$(current)
echo "  refresh debug log is $NOW"
[ "$ACTION" = status ] && exit 0

if [ "$NOW" = "$ACTION" ]; then
	echo "Already $ACTION; nothing to do."
	exit 0
fi

VALUE=0
[ "$ACTION" = on ] && VALUE=1
CONTENT=$(printf '[Service]\nEnvironment=DEBUG_REFRESH_LOG=%s\n' "$VALUE")

echo
echo "Plan:"
echo "  1. write runtime drop-in $DROPIN.conf for $UNIT (gone after a reboot):"
sed 's/^/       /' <<<"$CONTENT"
echo "  2. restart $UNIT (about a second; in-flight requests fail)"
echo "  3. check it is active and logged the expected startup line"

if [ "$CHECK" = 1 ]; then
	echo
	echo "--check: nothing was changed."
	exit 0
fi

if [ "$YES" != 1 ]; then
	read -r -p "Restart $UNIT on $REMOTE with the refresh debug log $ACTION? [y/N] " answer
	case $answer in y | Y | yes) ;; *) echo "Aborted; nothing was changed."; exit 1 ;; esac
fi

# --- Apply --------------------------------------------------------------------
echo "=== Writing drop-in ==="
remote "$SYSTEMCTL edit --runtime --stdin --drop-in=$DROPIN $UNIT" <<<"$CONTENT" ||
	die "could not write the drop-in; $UNIT was not restarted"
[ "$(current)" = "$ACTION" ] || die "drop-in written but $UNIT's environment does not show it; $UNIT was not restarted"

echo "=== Restarting $UNIT ==="
SINCE=$(remote 'date "+%Y-%m-%d %H:%M:%S"')
remote "$SYSTEMCTL restart $UNIT" || die "restart failed; see: $JOURNALCTL -u $UNIT -n 50"

for _ in 1 2 3 4 5 6 7 8 9 10; do
	remote "$SYSTEMCTL is-active --quiet $UNIT" && break
	sleep 1
done
remote "$SYSTEMCTL is-active --quiet $UNIT" || die "$UNIT is not active after the restart; see: $JOURNALCTL -u $UNIT -n 50"
echo "  ✓ $UNIT is active"

LOGGED=0
for _ in 1 2 3 4 5; do
	if remote "$JOURNALCTL -u $UNIT --since $(printf %q "$SINCE") --no-pager" | grep -q "$MARKER"; then
		LOGGED=1
		break
	fi
	sleep 1
done
if [ "$ACTION" = on ]; then
	[ "$LOGGED" = 1 ] || die "$UNIT restarted but did not log '$MARKER'; is the deployed build older than the flag?"
	echo "  ✓ startup logged '$MARKER'"
else
	[ "$LOGGED" = 0 ] || die "$UNIT restarted but still logged '$MARKER'"
	echo "  ✓ no '$MARKER' at startup"
fi
echo
echo "Refresh debug log is $ACTION on $REMOTE."
