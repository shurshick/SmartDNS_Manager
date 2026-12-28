#!/bin/sh
# Run inside an isolated OpenWrt VM. The two test resolvers must return
# different IPv4 addresses for the test domain. No UCI settings are edited.
set -eu
[ "$#" = 3 ] && [ -f /etc/openwrt_release ] || {
    echo "Usage: sh test-openwrt-failover.sh DOMAIN ENGINE_IP STOCK_IP" >&2
    exit 2
}
domain=$1
engine_ip=$2
stock_ip=$3
[ "$engine_ip" != "$stock_ip" ]

engine_pid=
for pid in $(pidof smartdns-manager); do
    if tr '\000' ' ' < "/proc/$pid/cmdline" | grep -q ' dns -c '; then
        engine_pid=$pid
        break
    fi
done
[ -n "$engine_pid" ]

wait_answer() {
    expected=$1
    start=$(date +%s)
    while [ $(( $(date +%s) - start )) -lt 55 ]; do
        if nslookup -type=A "$domain" 127.0.0.1 2>/dev/null |
            awk -v ip="$expected" '$1=="Address:" && $2==ip {found=1} END {exit !found}'; then
            echo "$domain -> $expected via port 53 after $(( $(date +%s) - start )) s"
            return 0
        fi
        sleep 1
    done
    echo "No answer from $expected through dnsmasq" >&2
    return 1
}

wait_answer "$engine_ip"
smartdns-manager verify
trap 'kill -CONT "$engine_pid" 2>/dev/null || true' EXIT
trap 'exit 1' HUP INT TERM
kill -STOP "$engine_pid"
wait_answer "$stock_ip"
if smartdns-manager verify; then
    echo "verify incorrectly passed during failover" >&2
    exit 1
fi
kill -CONT "$engine_pid"
wait_answer "$engine_ip"
smartdns-manager verify
