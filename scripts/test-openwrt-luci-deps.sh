#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export root
mkdir -p "$root/usr/bin" "$root/usr/lib/ucode" "$root/bin"
sed "s|/usr/|$root/usr/|g;s| /bin/| $root/bin/|g;s|=/bin/|=$root/bin/|g" \
 packaging/openwrt/smartdns-manager > "$root/init"
# shellcheck disable=SC1091
. "$root/init"
logger() { echo "$*" >> "$root/log"; }
cat > "$root/bin/opkg" <<'EOF'
#!/bin/sh
echo "$*" >> "$root/calls"
case "$2" in
 ucode) ln -s /bin/true "$root/usr/bin/ucode";;
 ucode-mod-fs) touch "$root/usr/lib/ucode/fs.so";;
 netcat) ln -s /bin/true "$root/usr/bin/netcat";;
esac
EOF
chmod +x "$root/bin/opkg"
luci_deps
wait
test "$(cat "$root/calls")" = "$(printf 'update\ninstall ucode\ninstall ucode-mod-fs\ninstall netcat')"
: > "$root/calls"
luci_deps
wait
test ! -s "$root/calls"
rm "$root/usr/bin/netcat"
printf '#!/bin/sh\necho "Usage: nc [IPADDR PORT]"\n' > "$root/bin/busybox"
chmod +x "$root/bin/busybox"
luci_deps
wait
test ! -s "$root/calls"
rm "$root/bin/busybox"
cp "$root/bin/opkg" "$root/usr/bin/apk"
luci_deps
wait
test "$(cat "$root/calls")" = "$(printf 'update\nadd netcat')"
rm "$root/usr/bin/netcat" "$root/usr/bin/apk"
ln -sf /bin/false "$root/bin/opkg"
luci_deps
wait
grep -q 'по-прежнему отсутствуют netcat' "$root/log"
rm "$root/bin/opkg"
luci_deps
wait
grep -q 'нет apk/opkg' "$root/log"
echo 'LuCI dependencies OK'
