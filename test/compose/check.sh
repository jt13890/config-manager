#!/usr/bin/env bash
# Starts each compose example and checks health, hardening, persistence across a
# re-create, and a clean stop. Needs Docker. Set CM_SKIP_BUILD=1 to use an
# existing image.
set -euo pipefail
cd "$(dirname "$0")/../../deploy/compose"
W=$(mktemp -d)
# No keys or passwords are provided: the server has to make them.
export CM_AGENT_PORT=38443 CM_ADMIN_PORT=38444 CM_PUBLIC_URL=https://localhost:38443
mkdir "$W/shims"
for n in rc-service rc-update; do
	printf '#!/bin/sh\n' >"$W/shims/$n"
	chmod 755 "$W/shims/$n"
done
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
password() { docker exec config-manager-server-1 config-manager-server admin-password; }
login() { api https://127.0.0.1:38444/api/login -d "{\"username\":\"admin\",\"password\":\"$(password)\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
# Pastes the server's install command on this machine, into a temporary prefix.
# The init system commands do nothing; the download, checks and enrollment are real.
install_agent() {
	command=$(api https://127.0.0.1:38444/api/tokens -H "Authorization: Bearer $(login)" -d '{}' |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["install_command"])') &&
		rm -rf "$W/prefix" &&
		PATH="$W/shims:$PATH" CM_PREFIX="$W/prefix" CM_INIT=openrc sh -c "$command" &&
		test -f "$W/prefix/var/lib/config-manager/identity.pem" &&
		"$W/prefix/usr/local/bin/config-manager-agent" version
}
# The documented first run, with nothing built or pulled beforehand.
if [ -z "${CM_SKIP_BUILD:-}" ]; then
	variant=(-f compose.postgres.yaml)
	dc up -d --build
	healthy
	dc down -v
	echo "PASS first run with --build"
fi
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
	install_agent || fail "install command"
	before=$(docker exec $C config-manager-server ca-fingerprint)
	keys="$(docker exec $C config-manager-server release-pubkey) $(password)"
	api https://127.0.0.1:38444/api/groups/persist -X PUT -H "Authorization: Bearer $(login)" -d '{}' >/dev/null
	dc up -d --no-build --force-recreate
	healthy
	[ "$(docker exec $C config-manager-server ca-fingerprint)" = "$before" ] || fail "CA changed"
	[ "$(docker exec $C config-manager-server release-pubkey) $(password)" = "$keys" ] || fail "release key or password changed"
	api https://127.0.0.1:38444/api/groups -H "Authorization: Bearer $(login)" | grep -q persist || fail "data lost"
	dc stop server
	[ "$(docker inspect -f '{{.State.ExitCode}}' $C)" = 0 ] || fail "unclean stop"
	dc down -v
	echo "PASS $v"
done
