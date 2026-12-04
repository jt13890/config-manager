#!/bin/sh
# Runs the static binaries inside Debian, Ubuntu and Alpine userlands: the agent
# enrolls and checks in against a server in another userland. There is no init
# system here, so init and service commands are shims; see test/integration for
# the real thing. Needs Docker.
set -eu
cd "$(dirname "$0")/../.."
W=$(mktemp -d)
NET=cm-userland-$$
cleanup() { docker rm -f "$NET-server" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; rm -rf "$W"; }
trap cleanup EXIT
mkdir -p "$W/bin" "$W/shims" "$W/data"
CGO_ENABLED=0 go build -o "$W/bin/server" ./cmd/server
CGO_ENABLED=0 go build -o "$W/bin/agent" ./cmd/agent
for n in systemctl rc-service haproxy sssctl sssd; do cp test/shims/shim "$W/shims/$n"; done
chmod 755 "$W" "$W/bin" "$W/shims" "$W"/shims/*
chmod 777 "$W/data"
echo userland-password >"$W/pw"
chmod 644 "$W/pw"
docker network create "$NET" >/dev/null
api() { curl -fsS --noproxy '*' --cacert "$W/data/ca/ca.crt" -H 'Content-Type: application/json' -H "Authorization: Bearer ${T:-}" "$@"; }
for server_image in alpine:latest debian:stable-slim; do
	docker rm -f "$NET-server" >/dev/null 2>&1 || true
	find "$W/data" -mindepth 1 -delete
	docker run -d --name "$NET-server" --network "$NET" --network-alias server -p 127.0.0.1:39444:8444 \
		-v "$W/bin:/b:ro" -v "$W/data:/data" -v "$W/pw:/pw:ro" -e CM_ADMIN_PASSWORD_FILE=/pw \
		-e CM_SERVER_NAMES=server,127.0.0.1 -e CM_POLL_SECONDS=1 "$server_image" /b/server >/dev/null
	i=0
	until docker exec "$NET-server" /b/server healthcheck >/dev/null 2>&1; do
		i=$((i + 1))
		[ $i -lt 30 ] || { docker logs "$NET-server"; exit 1; }
		sleep 1
	done
	chmod 755 "$W/data/ca" 2>/dev/null || true
	T=$(api https://127.0.0.1:39444/api/login -d '{"username":"admin","password":"userland-password"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
	api https://127.0.0.1:39444/api/configs -d '{"service":"haproxy","path":"/etc/haproxy/haproxy.cfg","scope":"group","target":"u","content":"# delivered\n"}' >/dev/null
	for image in alpine:latest debian:stable-slim ubuntu:24.04; do
		R=$(api https://127.0.0.1:39444/api/tokens -d '{"group":"u"}')
		token=$(echo "$R" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
		fp=$(echo "$R" | sed -n 's/.*"ca_fingerprint":"\([^"]*\)".*/\1/p')
		out=$(docker run --rm --network "$NET" -v "$W/bin:/b:ro" -v "$W/shims:/shims:ro" -e CM_ENROLL_TOKEN="$token" -e FP="$fp" "$image" sh -c '
			export PATH=/shims:$PATH SHIM_CTL=/tmp/ctl SHIM_ROOT=/tmp/root
			mkdir -p $SHIM_CTL $SHIM_ROOT
			/b/agent enroll -state-dir /tmp/state -server https://server:8443 -ca-fingerprint $FP >/dev/null
			timeout 12 /b/agent run -state-dir /tmp/state -root /tmp/root -init openrc -wait 2 2>/tmp/log || true
			cat $SHIM_ROOT/etc/haproxy/haproxy.cfg || cat /tmp/log')
		if [ "$out" = "# delivered" ]; then
			echo "PASS server on $server_image, agent on $image"
		else
			echo "FAIL server on $server_image, agent on $image: $out"
			exit 1
		fi
	done
done
