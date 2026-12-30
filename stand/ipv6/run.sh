#!/usr/bin/env bash
# The stand of recursion over IPv6, as root on Linux: bash stand/ipv6/run.sh. Needs go, ip, tc and nft; about five minutes.
# Two network namespaces joined by a veth pair, without a way out. The addresses look public because the resolver does not take
# name servers at documentation addresses.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d /tmp/mgdns-ipv6.XXXXXX)
CGO_ENABLED=0 go build -o "$work/ipv6" ./stand/ipv6
r=mgv6r-$$ s=mgv6s-$$ server=""
trap '[ -z "$server" ] || kill "$server" 2>/dev/null; ip netns del "$r" 2>/dev/null; ip netns del "$s" 2>/dev/null; echo "left: $work"' EXIT
ip netns add "$r"
ip netns add "$s"
ip -n "$r" link add eth0 type veth peer name eth0 netns "$s"
for n in "$r" "$s"; do
	ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.eth0.disable_ipv6=0
	ip -n "$n" link set lo up
	ip -n "$n" link set eth0 up
done
ip -n "$r" addr add 10.9.0.1/24 dev eth0
ip -n "$r" addr add fd09::1/64 dev eth0 nodad
ip -n "$s" addr add 10.9.0.2/24 dev eth0
ip -n "$s" addr add fd09::2/64 dev eth0 nodad
ip -n "$r" route add 5.0.0.0/8 via 10.9.0.2
ip -n "$r" -6 route add 2a00::/16 via fd09::2
# every address of the two ranges is this host: the servers answer from the one they were asked at
ip netns exec "$s" sysctl -qw net.ipv6.ip_nonlocal_bind=1 net.ipv4.ip_nonlocal_bind=1
ip -n "$s" route add local 5.0.0.0/8 dev lo
ip -n "$s" -6 route add local 2a00::/16 dev lo
ip netns exec "$s" tc qdisc add dev eth0 root netem delay 40ms limit 10000
ip netns exec "$s" "$work/ipv6" serve >"$work/serve.log" 2>&1 &
server=$!
for _ in $(seq 50); do
	if grep -q ready "$work/serve.log"; then break; fi
	sleep 0.2
done
grep -q ready "$work/serve.log" || { cat "$work/serve.log"; exit 1; }
SERVERS_NS=$s ip netns exec "$r" "$work/ipv6" check
