#!/usr/bin/env bash
set -u
if ! { docker build -t sssd-diag -f test/integration/Dockerfile.openrc test/integration && docker run -d --name diag --privileged sssd-diag; } >/tmp/b.log 2>&1; then
	echo "::error::$(tail -n 20 /tmp/b.log | cut -c1-200 | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')"
	exit 1
fi
sleep 8
note() { # title script
	out=$(docker exec diag sh -c "$2" 2>&1 | cut -c1-200 | tail -n 35 | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')
	echo "::notice title=$1::$out"
}
conf='printf "[sssd]\nservices = nss\ndomains = d\n\n[domain/d]\nid_provider = ldap\nldap_uri = ldap://127.0.0.1\nldap_search_base = dc=example,dc=com\n" >/etc/sssd/sssd.conf; chmod 600 /etc/sssd/sssd.conf'
note openrc "$conf; cat /etc/init.d/sssd; rc-status; rc-service sssd restart; echo rc=\$?; for i in 1 2 8; do sleep \$i; rc-service sssd status; ps -o pid,ppid,args | grep [s]ss; done; ls -l /run/sssd.pid; cat /run/sssd.pid; echo; cat /run/openrc/daemons/sssd/*"
note daemon "rc-service sssd zap; pkill sssd; sleep 2; rm -f /run/sssd.pid; sssd -D --logger=files -d 0x0070; echo rc=\$?; sleep 10; ps -o pid,ppid,args | grep [s]ss; ls -l /run/*.pid /var/log/sssd; tail -n 12 /var/log/sssd/sssd.log"
note foreground "pkill sssd; sleep 2; timeout 10 sssd -i --logger=stderr -d 0x0070; echo exit \$?"
note version "apk list --installed 2>/dev/null | grep sssd"
fixed="pkill sssd; sleep 2; rc-service sssd zap; rm -f /run/sssd.pid; sed -i '/^command_background/d' /etc/init.d/sssd"
note fixed-good "$fixed; $conf; rc-service sssd start; echo rc=\$?; for i in 2 8 20; do sleep \$i; rc-service sssd status; done; ps -o pid,ppid,args | grep '[s]ssd'; cat /run/sssd.pid"
note fixed-bad "$conf; sed -i 's/id_provider = ldap/id_provider = nosuchprovider/' /etc/sssd/sssd.conf; rc-service sssd restart; echo restart rc=\$?; for i in 0 1 1 1 2 3 5 10 30; do sleep \$i; echo \"after +\$i s: \$(rc-service sssd status 2>&1)\"; done"
