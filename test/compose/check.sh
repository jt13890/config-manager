#!/usr/bin/env bash
# Starts each compose example and checks health, hardening, persistence across a
# re-create, and a clean stop. Needs Docker. Set CM_SKIP_BUILD=1 to use an
# existing image.
set -euo pipefail
cd "$(dirname "$0")/../../deploy/compose"
W=$(mktemp -d)
export CM_SECRETS_DIR=$W CM_AGENT_PORT=38443 CM_ADMIN_PORT=38444
printf 'compose-check-password\n' >"$W/admin_password"
printf 'compose-check-db\n' >"$W/db_password"
chmod 755 "$W"
chmod 644 "$W"/*
variant=()
dc() { docker compose -f compose.yaml "${variant[@]}" "$@"; }
trap 'dc down -v >/dev/null 2>&1 || true; rm -rf "$W"' EXIT
fail() {
	echo "::error::compose ${variant[*]}: $*"
	dc logs --tail 20
	exit 1
}
healthy() {
	for _ in $(seq 40); do
		[ "$(docker inspect -f '{{.State.Health.Status}}' config-manager-server-1)" = healthy ] && return
		sleep 2
	done
	fail "server never became healthy"
}
api() { curl -fsSk --noproxy '*' --retry 10 --retry-all-errors --retry-delay 1 -H 'Content-Type: application/json' "$@"; }
login() { api https://127.0.0.1:38444/api/login -d '{"username":"admin","password":"compose-check-password"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
[ -n "${CM_SKIP_BUILD:-}" ] || dc build
for v in sqlite postgres proxy; do
	case $v in
	sqlite) variant=() ;;
	*) variant=(-f "compose.$v.yaml") ;;
	esac
	dc up -d --no-build
	healthy
	C=config-manager-server-1
	got=$(docker inspect -f '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}}' $C)
	[ "$got" = "65532:65532 true [ALL] [no-new-privileges:true]" ] || fail "hardening: $got"
	before=$(docker exec $C config-manager-server ca-fingerprint)
	api https://127.0.0.1:38444/api/groups/persist -X PUT -H "Authorization: Bearer $(login)" -d '{}' >/dev/null
	dc up -d --no-build --force-recreate
	healthy
	[ "$(docker exec $C config-manager-server ca-fingerprint)" = "$before" ] || fail "CA changed"
	api https://127.0.0.1:38444/api/groups -H "Authorization: Bearer $(login)" | grep -q persist || fail "data lost"
	dc stop server
	[ "$(docker inspect -f '{{.State.ExitCode}}' $C)" = 0 ] || fail "unclean stop"
	dc down -v
	echo "PASS $v"
done
