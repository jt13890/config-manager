#!/bin/sh
# The installer embeds the service files; fail if they drift apart.
set -eu
cd "$(dirname "$0")/.."
check() { awk -v b="$1" -v e="$2" '$0~e{f=0} f{print} $0~b{f=1}' scripts/install.sh | diff - "$3"; }
check "<<'UNIT'$" '^UNIT$' deploy/systemd/config-manager-agent.service
check "<<'RC'$" '^RC$' deploy/openrc/config-manager-agent
