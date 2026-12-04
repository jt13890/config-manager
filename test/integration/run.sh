#!/usr/bin/env bash
# Integration suite with real init systems, real HAProxy and real SSSD.
# Usage: make integration        (needs Docker, Go, curl and jq)
# Set KEEP=1 to leave the containers running afterwards.
#
# Scenarios, on each of Debian and Ubuntu (systemd) and Alpine (OpenRC):
#   1 install.sh installs, enrolls and starts the agent service
#   2 HAProxy config is delivered, validated, reloaded and serving
#   3 an invalid config is rejected and the old one keeps serving
#   4 a config that passes validation but fails its health check is rolled back
#   5 drift is overwritten under the overwrite policy
#   6 sssd.conf is installed 0600 root:root and SSSD restarts; a config SSSD
#     cannot start with is refused or rolled back
#   7 with the server down the config stays, and check-ins resume afterwards
#   8 a signed update is installed and confirmed through the init system
#   9 a signed release that never checks in is rolled back
# Host names are fixed single words, and functions are called indirectly.
# shellcheck disable=SC2016,SC2086,SC2317
set -euo pipefail
cd "$(dirname "$0")/../.."
HOSTS="debian ubuntu alpine"
W=$(mktemp -d)
go run ./cmd/release-sign keygen -out "$W/keys" >/dev/null || { echo "::error::keygen failed"; exit 1; }
CM_RELEASE_PUBKEY=$(cat "$W/keys/release.pub")
export CM_RELEASE_PUBKEY
dc() { docker compose -f test/integration/compose.yaml "$@"; }
RESULTS=''
esc() { sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}'; }
cleanup() {
	[ -z "$RESULTS" ] || echo "::notice title=Integration results::$RESULTS"
	[ -n "${KEEP:-}" ] || dc down -v >/dev/null 2>&1 || true
	rm -rf "$W"
}
trap cleanup EXIT
FAILED=0
pass() {
	echo "PASS $*"
	RESULTS+="PASS $*%0A"
}
fail() {
	echo "::error::FAIL $*"
	RESULTS+="FAIL $(echo "$*" | cut -c1-80)%0A"
	FAILED=1
}

# CI logs need a login to read, so failures are also raised as annotations.
step() { # name command...
	local name=$1
	shift
	if ! "$@" >"$W/step.log" 2>&1; then
		cat "$W/step.log"
		echo "::error::$name failed:%0A$({ grep -E "ERROR|error:|not found|no such" "$W/step.log" | tail -n 8; tail -n 12 "$W/step.log"; } | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')"
		exit 1
	fi
}

build_release() { # version [script]
	mkdir -p "$W/$1"
	if [ $# -gt 1 ]; then
		for a in amd64 armv7; do printf '%s' "$2" >"$W/$1/config-manager-agent-linux-$a"; done
	else
		make agents VERSION="$1" RELEASE_PUBKEY="$CM_RELEASE_PUBKEY" >/dev/null
		cp dist/config-manager-agent-linux-* "$W/$1/"
	fi
	go run ./cmd/release-sign sign -dir "$W/$1" -version "$1" -key-file "$W/keys/release.key"
}

step "image build" dc build
step "start" dc up -d
for _ in $(seq 60); do
	dc exec -T server config-manager-server healthcheck >/dev/null 2>&1 && break
	sleep 2
done
dc exec -T server config-manager-server ca-cert >"$W/ca.crt"
FP=$(dc exec -T server config-manager-server ca-fingerprint | tr -d '\r\n')
URL=https://127.0.0.1:28444
TOKEN=''
api() { # method path [json]
	curl -fsS --noproxy '*' --cacert "$W/ca.crt" -X "$1" "$URL$2" -H 'Content-Type: application/json' \
		-H "Authorization: Bearer $TOKEN" ${3:+--data-binary "$3"}
}
TOKEN=$(api POST /api/login '{"username":"admin","password":"integration-password"}' | jq -r .token)
upload() {
	curl -fsS --noproxy '*' --cacert "$W/ca.crt" "$URL/api/releases" -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/gzip' --data-binary "@$W/$1/config-manager-release-$1.tar.gz" >/dev/null
}
step "release 1.0.0" build_release 1.0.0
step "upload" upload 1.0.0

declare -A ID
group() { api PUT "/api/groups/$1" "$2" >/dev/null; }
publish() { # group service path content
	api POST /api/configs "$(jq -n --arg g "$1" --arg s "$2" --arg p "$3" --arg c "$4" \
		'{service:$s,path:$p,scope:"group",target:$g,content:($c+"\n")}')" >/dev/null
}
wait_for() { # seconds command...
	local end=$((SECONDS + $1))
	shift
	until "$@" >/dev/null 2>&1; do
		[ $SECONDS -lt $end ] || return 1
		sleep 1
	done
}
count() { api GET "/api/deployments?host=${ID[$1]}" | jq "[.[]|select(.status==\"$2\")]|length"; }
has_count() { [ "$(count "$1" "$2")" -ge "$3" ]; }
sssd_applied() { [ "$(api GET "/api/deployments?host=${ID[$1]}" | jq '[.[]|select(.service=="sssd" and .status=="applied")]|length')" -ge 1 ]; }
agent_version() { [ "$(api GET "/api/hosts/${ID[$1]}" | jq -r .host.report.agent_version)" = "$2" ]; }
x() { dc exec -T "$@"; }
serving() { [ "$(x "$1" curl -fsS --max-time 2 http://127.0.0.1:18080/)" = "$2" ]; }
cfg() { # answer [bind]
	printf 'global\n\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\nfrontend t\n  bind %s\n  http-request return status 200 content-type text/plain string %s\n' "${2:-127.0.0.1:18080}" "$1"
}
svc() { # host verb service
	if [ "$1" = alpine ]; then x "$1" rc-service "$3" "$2"; else x "$1" systemctl "$2" "$3"; fi
}
running() { # host service
	if [ "$1" = alpine ]; then x "$1" rc-service "$2" status; else x "$1" systemctl is-active --quiet "$2"; fi
}
agent_log() {
	if [ "$1" = alpine ]; then x "$1" tail -n 8 /var/log/config-manager-agent.log; else x "$1" journalctl -u config-manager-agent -n 8 --no-pager -o cat; fi
}

for h in $HOSTS; do
	group "$h" '{}'
	if [ "$h" = alpine ]; then
		x $h sh -c 'mkdir -p /etc/conf.d && echo CM_AGENT_OPTS=\"-update-timeout 40s -wait 5\" >/etc/conf.d/config-manager-agent'
		wait_for 60 x $h rc-status default || fail "$h: OpenRC did not boot"
	else
		x $h sh -c 'echo CM_AGENT_OPTS=-update-timeout=40s >/etc/default/config-manager-agent'
		wait_for 60 x $h sh -c 'systemctl is-system-running | grep -Eq "running|degraded"' || fail "$h: systemd did not boot"
	fi
	token=$(api POST /api/tokens "{\"group\":\"$h\"}" | jq -r .token)
	dc cp scripts/install.sh "$h:/root/install.sh" >/dev/null
	if x -e CM_ENROLL_TOKEN="$token" $h sh /root/install.sh --server https://server:8443 --ca-fingerprint "$FP" \
		--release-key "$CM_RELEASE_PUBKEY" --version 1.0.0 && wait_for 30 running $h config-manager-agent; then
		pass "$h 1 install and enroll"
	else
		fail "$h 1 install: $(agent_log $h 2>&1 | tail -4 | tr '\n' ' ')"
		continue
	fi
	ID[$h]=$(x $h sed -n 's/.*"agent_id":"\([^"]*\)".*/\1/p' /var/lib/config-manager/agent.json | tr -d '\r\n')
	why() { api GET "/api/deployments?host=${ID[$h]}" | jq -r '.[0]|"\(.service) \(.status) \(.message)"' | tr '\n' ' ' | cut -c1-600; }

	publish $h haproxy /etc/haproxy/haproxy.cfg "$(cfg v1)"
	if wait_for 60 serving $h v1; then
		pass "$h 2 deliver and reload"
	else
		fail "$h 2 deliver: $(why)"
		diag=$(
			x $h sh -c 'systemctl cat haproxy 2>/dev/null | grep -E "^(Exec|Type|Env)"; systemctl status haproxy --no-pager 2>&1 | head -5; journalctl -u haproxy --no-pager -o cat 2>/dev/null | tail -n 25; cat /etc/haproxy/haproxy.cfg | head -12' 2>&1 | cut -c1-220 | esc
		)
		echo "::error title=$h haproxy diagnostics::$diag"
		continue # the following scenarios depend on this one
	fi
	publish $h haproxy /etc/haproxy/haproxy.cfg "$(printf 'frontend broken\n  nonsense\n')"
	if wait_for 60 has_count $h validation_failed 1 && serving $h v1; then pass "$h 3 validation failure"; else fail "$h 3: $(why)"; fi
	# A reload can report success even though the new listeners are wrong, so the
	# port health check is what must catch this one.
	group $h '{"health_tcp":{"haproxy":["127.0.0.1:18080"]}}'
	publish $h haproxy /etc/haproxy/haproxy.cfg "$(cfg v2 127.0.0.1:18099)"
	if wait_for 90 has_count $h rolled_back 1 && wait_for 20 serving $h v1; then pass "$h 4 health failure rollback"; else fail "$h 4: $(why)"; fi
	publish $h haproxy /etc/haproxy/haproxy.cfg "$(cfg v3)"
	wait_for 60 serving $h v3 || fail "$h: could not recover after rollback: $(why)"
	group $h '{"drift_policy":"overwrite","health_tcp":{"haproxy":["127.0.0.1:18080"]}}'
	x $h sh -c 'echo "# local edit" >>/etc/haproxy/haproxy.cfg'
	if wait_for 60 x $h sh -c '! grep -q "local edit" /etc/haproxy/haproxy.cfg'; then pass "$h 5 drift overwrite"; else fail "$h 5: $(why)"; fi

	if x $h sh -c 'command -v sssctl' >/dev/null; then
		[ "$h" = alpine ] && x $h rc-update add sssd default >/dev/null
		publish $h sssd /etc/sssd/sssd.conf "$(printf '[sssd]\nservices = nss\ndomains = d\n\n[domain/d]\nid_provider = ldap\nldap_uri = ldap://127.0.0.1\nldap_search_base = dc=example,dc=com\n')"
		attrs() { x $h stat -c '%a %U %G' /etc/sssd/sssd.conf | tr -d '\r'; }
		secure() { case $(attrs) in "600 root root" | "640 root root" | "640 root sssd") ;; *) return 1 ;; esac; }
		if wait_for 90 sssd_applied $h && secure && running $h sssd; then
			sleep 15 # a rewrite loop would show up as further results
			n=$(api GET "/api/deployments?host=${ID[$h]}" | jq '[.[]|select(.service=="sssd")]|length')
			if [ "$n" = 1 ]; then pass "$h 6 sssd apply ($(attrs))"; else fail "$h 6 sssd: applied $n times"; fi
		else
			fail "$h 6 sssd: attributes '$(attrs)', active=$(running $h sssd >/dev/null 2>&1 && echo yes || echo no): $(why)"
			diag=$(
				x $h sh -c 'printf "[sssd]\nservices = nss\ndomains = d\n\n[domain/d]\nid_provider = ldap\nldap_uri = ldap://127.0.0.1\nldap_search_base = dc=example,dc=com\n" >/etc/sssd/sssd.conf; chmod 600 /etc/sssd/sssd.conf; sssd --version; timeout 20 sssd -i --logger=stderr -d 0x0070; echo "exit $?"; tail -n 5 /var/log/sssd/*.log; ls -ld /var/lib/sss /var/lib/sss/* /run/sssd /var/log/sssd; rm /etc/sssd/sssd.conf' 2>&1 | cut -c1-220 | tail -n 30 | esc
			)
			echo "::error title=$h sssd diagnostics::$diag"
		fi
		echo "::notice::$h sssd.conf after start: $(attrs)"
		# SSSD cannot start with this one. Whether the validator or the rollback
		# stops it, the old config must be back and SSSD running.
		publish $h sssd /etc/sssd/sssd.conf "$(printf '[sssd]\nservices = nss\ndomains = d\n\n[domain/d]\nid_provider = nosuchprovider\n')"
		refused() { api GET "/api/deployments?host=${ID[$h]}" | jq -e 'any(.[]; .service=="sssd" and (.status=="rolled_back" or .status=="validation_failed"))'; }
		if wait_for 150 refused && x $h sh -c '! grep -q nosuchprovider /etc/sssd/sssd.conf' && wait_for 20 running $h sssd; then
			pass "$h 6b sssd bad config refused ($(api GET "/api/deployments?host=${ID[$h]}" | jq -r '[.[]|select(.service=="sssd")][0].status'))"
		else
			fail "$h 6b sssd bad config: $(why)"
		fi
	else
		echo "SKIP $h 6 sssd: sssctl is not available"
		RESULTS+="SKIP $h 6 sssd: sssctl is not available%0A"
	fi
done

dc stop server >/dev/null
sleep 10
for h in $HOSTS; do
	[ -n "${ID[$h]:-}" ] || continue
	if serving $h v3 && running $h config-manager-agent; then pass "$h 7a server down"; else fail "$h 7a server down"; fi
done
dc start server >/dev/null
wait_for 60 api GET /api/me || fail "server did not return"
for h in $HOSTS; do
	[ -n "${ID[$h]:-}" ] || continue
	publish $h haproxy /etc/haproxy/haproxy.cfg "$(cfg v4)"
	if wait_for 400 serving $h v4; then pass "$h 7b check-ins resume"; else fail "$h 7b resume: $(agent_log $h | tail -3 | tr '\n' ' ')"; fi
done

build_release 1.1.0
upload 1.1.0
api PUT /api/rollout '{"agent_version":"1.1.0"}' >/dev/null
for h in $HOSTS; do
	[ -n "${ID[$h]:-}" ] || continue
	if wait_for 120 agent_version $h 1.1.0 && wait_for 60 has_count $h updated 1; then pass "$h 8 self-update"; else fail "$h 8: $(agent_log $h | tail -4 | tr '\n' ' ')"; fi
done
build_release 1.2.0 "$(printf '#!/bin/sh\n[ "$1" = version ] && { echo 1.2.0; exit 0; }\n[ "$1" = update-guard ] && exit 0\nexec sleep 3600\n')"
upload 1.2.0
api PUT /api/rollout '{"agent_version":"1.2.0"}' >/dev/null
for h in $HOSTS; do
	[ -n "${ID[$h]:-}" ] || continue
	if wait_for 180 has_count $h rolled_back 2 && wait_for 30 agent_version $h 1.1.0 && running $h config-manager-agent; then
		pass "$h 9 automatic rollback"
	else
		fail "$h 9: $(agent_log $h | tail -4 | tr '\n' ' ')"
	fi
done
exit $FAILED
