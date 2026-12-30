#!/bin/sh
# SPDX-License-Identifier: MIT
# Functions and variables below are used by the sourced service scripts.
# shellcheck disable=SC2317,SC2034
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
unset SDM_QUIC_DIAGNOSTICS
mkdir -p "$root/etc/smartdns-manager" "$root/sbin"
cat > "$root/sbin/smartdns-manager" <<'EOF'
#!/bin/sh
echo "${SDM_QUIC_DIAGNOSTICS:-off}" > "$RESULT"
EOF
chmod +x "$root/sbin/smartdns-manager"
export RESULT="$root/result"
flag=$root/etc/smartdns-manager/quic-diagnostics.enabled
for expected in off 1 1 off; do
 case "$expected" in off) rm -f "$flag";; 1) test -f "$flag" || touch "$flag";; esac
 # Replace both service scripts as the package installer does.
 sed -n '/^start() {/,/^}/p' packaging/keenetic/smartdns-dns | sed "s|/opt/|$root/|g;s/sleep 1/wait/" > "$root/start"
 (
  PID=$root/pid LOG=$root/dns.log wanted=$root/isolation
  alive() { test -f "$RESULT"; }
  rm -f "$RESULT"
  # shellcheck disable=SC1091
  . "$root/start"
  start
  test "$(cat "$RESULT")" = "$expected"
 )
 sed -n '/^start_service() {/,/^}/p' packaging/openwrt/smartdns-dns | sed "s|/etc/|$root/etc/|g" > "$root/openwrt"
 (
  env_value=off
  procd_open_instance() { instance=${1:-dns}; }
  procd_set_param() {
   if [ "$1" = env ]; then
    test "$instance" = dns
    env_value=${2#SDM_QUIC_DIAGNOSTICS=}
   fi
  }
  procd_close_instance() { :; }
  # shellcheck disable=SC1091
  . "$root/openwrt"
  start_service
  test "$env_value" = "$expected"
 )
done
echo 'QUIC diagnostics: default, enable, service replacement and disable OK'
