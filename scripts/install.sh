#!/bin/sh
# Installs the Config Manager agent on Debian, Ubuntu or Alpine (x86_64, armv7l).
# Needs root, curl and openssl 3.
#
#   CM_ENROLL_TOKEN=... ./install.sh --server https://cm.example.com:8443 \
#       --ca-fingerprint HEX --release-key BASE64 --version 1.0.0
#
# The server also serves this script with its own values filled in: use the
# command shown when you create an enrollment token.
#
# CM_PREFIX (a directory) and CM_INIT exist for testing.
set -eu
umask 022

die() { echo "install: $*" >&2; exit 1; }

# A server that serves this script fills these in; options override them.
SERVER='' FP='' KEY='' VERSION=''
while [ $# -gt 0 ]; do
	[ $# -ge 2 ] || die "$1 needs a value"
	case $1 in
	--server) SERVER=${2%/} ;;
	--ca-fingerprint) FP=$2 ;;
	--release-key) KEY=$2 ;;
	--version) VERSION=$2 ;;
	*) die "unknown option $1" ;;
	esac
	shift 2
done
case $SERVER in https://*) ;; *) die "--server must be an https URL" ;; esac
if [ -z "$FP" ] || [ -z "$KEY" ] || [ -z "$VERSION" ]; then
	die "--ca-fingerprint, --release-key and --version are required"
fi
printf '%s' "$VERSION" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || die "invalid version"
FP=$(printf '%s' "$FP" | tr 'A-F' 'a-f' | tr -d ':')
PREFIX=${CM_PREFIX:-}
[ -n "$PREFIX" ] || [ "$(id -u)" = 0 ] || die "run as root"
for tool in curl openssl sha256sum base64; do
	command -v "$tool" >/dev/null || die "$tool is required (apt-get install $tool / apk add $tool)"
done

# 1. Detect the platform.
OSREL=${CM_OS_RELEASE:-/etc/os-release}
# shellcheck disable=SC1090
OS=$(. "$OSREL" && echo "$ID")
# Derivatives such as postmarketOS are accepted through ID_LIKE.
FAMILY=
# shellcheck disable=SC1090
for id in $OS $(. "$OSREL" && echo "${ID_LIKE:-}"); do
	case $id in debian | ubuntu | alpine)
		FAMILY=$id
		break
		;;
	esac
done
[ -n "$FAMILY" ] || die "unsupported distribution: $OS"
case $(uname -m) in
x86_64) ARCH=amd64 ;;
armv7l | armv7*) ARCH=armv7 ;;
*) die "unsupported architecture: $(uname -m)" ;;
esac
INIT=${CM_INIT:-}
if [ -z "$INIT" ]; then
	if [ -d /run/systemd/system ]; then
		INIT=systemd
	elif [ -x /sbin/openrc-run ]; then
		INIT=openrc
	else
		die "neither systemd nor OpenRC found"
	fi
fi
echo "install: $OS, $ARCH, $INIT"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# The CA is fetched without verification and then checked against the pinned
# fingerprint. Everything afterwards is verified against it.
curl -fsSk --max-time 30 -o "$TMP/bundle.pem" "$SERVER/v1/ca"
awk '{print} /END CERTIFICATE/{exit}' "$TMP/bundle.pem" >"$TMP/ca.pem"
GOT=$(grep -v -- ----- "$TMP/ca.pem" | base64 -d | sha256sum | cut -d' ' -f1)
[ "$GOT" = "$FP" ] || die "CA fingerprint mismatch: refusing to continue"
get() { curl -fsS --max-time 300 --cacert "$TMP/ca.pem" -o "$TMP/$1" "$SERVER/v1/releases/$VERSION/$1"; }

# 2-3. Download and verify signature, then hash.
get manifest.json
get manifest.sig
printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$KEY" >"$TMP/release.pem"
base64 -d <"$TMP/manifest.sig" >"$TMP/sig.bin"
openssl pkeyutl -verify -pubin -inkey "$TMP/release.pem" -rawin -in "$TMP/manifest.json" -sigfile "$TMP/sig.bin" >/dev/null 2>&1 ||
	die "manifest signature is not valid"
head -n1 "$TMP/manifest.json" | grep -qF "\"version\":\"$VERSION\"" || die "manifest is for another version"
LINE=$(grep -F "\"os\":\"linux\",\"arch\":\"$ARCH\"" "$TMP/manifest.json") || die "no binary for $ARCH"
FILE=config-manager-agent-linux-$ARCH
SUM=$(printf '%s' "$LINE" | sed -n 's/.*"sha256":"\([0-9a-f]\{64\}\)".*/\1/p')
get "$FILE"
[ "$(sha256sum "$TMP/$FILE" | cut -d' ' -f1)" = "$SUM" ] || die "binary hash mismatch"

# 4. Install.
BIN=$PREFIX/usr/local/bin/config-manager-agent
STATE=$PREFIX/var/lib/config-manager
mkdir -p "${BIN%/*}"
install -m 0755 "$TMP/$FILE" "$BIN.new"
mv "$BIN.new" "$BIN"

# 5. Service definition.
if [ "$INIT" = systemd ]; then
	mkdir -p "$PREFIX/etc/systemd/system"
	cat >"$PREFIX/etc/systemd/system/config-manager-agent.service" <<'UNIT'
[Unit]
Description=Config Manager agent
Wants=network-online.target
After=network-online.target

[Service]
# Rolls back an update that cannot start. Ignored until an update has happened.
ExecStartPre=-/usr/local/bin/config-manager-agent.bak update-guard
# Extra flags: CM_AGENT_OPTS="..." in this file.
EnvironmentFile=-/etc/default/config-manager-agent
ExecStart=/usr/local/bin/config-manager-agent run $CM_AGENT_OPTS
Restart=always
RestartSec=5
StateDirectory=config-manager
StateDirectoryMode=0700
# Root, limited to what installing config files needs.
CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=full
ReadWritePaths=-/etc/haproxy -/etc/sssd /usr/local/bin -/var/lib/sss
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
UNIT
else
	mkdir -p "$PREFIX/etc/init.d"
	cat >"$PREFIX/etc/init.d/config-manager-agent" <<'RC'
#!/sbin/openrc-run
# shellcheck shell=sh disable=SC2034
name="Config Manager agent"
supervisor=supervise-daemon
command=/usr/local/bin/config-manager-agent
# Extra flags: CM_AGENT_OPTS="..." in /etc/conf.d/config-manager-agent.
command_args="run ${CM_AGENT_OPTS:-}"
output_log=/var/log/config-manager-agent.log
error_log=/var/log/config-manager-agent.log
respawn_delay=5
respawn_max=0

depend() {
	use net
	after firewall
}

start_pre() {
	checkpath -d -m 0700 /var/lib/config-manager
	# Rolls back an update that cannot start.
	if [ -x "$command.bak" ]; then
		"$command.bak" update-guard || ewarn "update guard failed"
	fi
}
RC
	chmod 0755 "$PREFIX/etc/init.d/config-manager-agent"
fi

# 6. Enroll. The token comes from the environment, never from the command line.
if [ -f "$STATE/identity.pem" ]; then
	echo "install: already enrolled"
else
	[ -n "${CM_ENROLL_TOKEN:-}" ] || die "set CM_ENROLL_TOKEN"
	"$BIN" enroll -state-dir "$STATE" -server "$SERVER" -ca-fingerprint "$FP" -release-key "$KEY"
fi

# 7. Start.
if [ "$INIT" = systemd ]; then
	systemctl daemon-reload
	systemctl enable config-manager-agent
	systemctl restart config-manager-agent
else
	rc-update add config-manager-agent default
	rc-service config-manager-agent restart
fi
echo "install: done"
