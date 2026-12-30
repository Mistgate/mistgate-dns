#!/bin/sh
# A validating Unbound on 127.0.0.1:5353 for TestLiveDNSSEC to compare with. Its config and trust anchor lie where the
# package's AppArmor profile lets it read them; the service of the package is not used.
set -eu
sudo apt-get update -q
sudo apt-get install -y -q --no-install-recommends unbound dns-root-data bind9-dnsutils
sudo systemctl disable --now unbound || true
sudo install -o unbound -g unbound -m 644 /usr/share/dns/root.key /var/lib/unbound/compare.key
sudo tee /etc/unbound/compare.conf > /dev/null <<CONF
server:
	interface: 127.0.0.1
	port: 5353
	pidfile: ""
	use-syslog: no
	logfile: ""
	do-daemonize: no
	module-config: "validator iterator"
	auto-trust-anchor-file: "/var/lib/unbound/compare.key"
	do-ip6: no
	ede: yes
remote-control:
	control-enable: yes
	control-interface: 127.0.0.1
	control-use-cert: no
CONF
log=$(mktemp)
sudo unbound -c /etc/unbound/compare.conf > "$log" 2>&1 &
for _ in $(seq 30); do
	if dig +dnssec @127.0.0.1 -p 5353 . SOA | grep -q 'flags:[^;]* ad[ ;]'; then
		exit 0
	fi
	sleep 1
done
echo "Unbound does not validate" >&2
cat "$log" >&2
exit 1
