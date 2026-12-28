#!/bin/sh
# SmartDNS Manager installer. SPDX-License-Identifier: MIT
set -eu
PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
VERSION=0.12.0
REPO=shurshick/SmartDNS_Manager
action=install
case "${1:-}" in
 --check) action=check; shift;;
 --update) action=update; shift;;
 --uninstall) action=uninstall; shift;;
 --help|-h) echo 'sh install.sh [--check|--update|--uninstall] [LAN_IPV4]; SDM_LAN_IP selects the Keenetic LAN address'; exit 0;;
esac
die() { echo "SmartDNS Manager: $*" >&2; exit 1; }
[ "$#" -le 1 ] || die 'укажите одно действие и необязательный LAN IPv4'
case "${1:-}" in -*) die 'неизвестное действие; используйте --help';; esac
if [ -f /etc/openwrt_release ]; then
 platform=openwrt; runtime=/usr/sbin/smartdns-manager; owner=/etc/smartdns-manager-install/owner.json
elif [ -f /opt/etc/init.d/rc.func ]; then
 platform=keenetic; runtime=/opt/sbin/smartdns-manager; owner=/opt/var/lib/smartdns-manager-install/owner.json
else die 'нужен OpenWrt или Keenetic / Netcraze с установленным Entware'; fi
if [ "$action" = uninstall ]; then
 [ "$(id -u)" = 0 ] || die 'запустите от root'
 [ -f "$owner" ] && [ -x "$runtime" ] || die 'установленный менеджер не найден'
 if [ "$platform" = keenetic ]; then
  lan=${SDM_LAN_IP:-${1:-}}
  if [ -z "$lan" ]; then
   for config in /opt/etc/smartdns.conf /opt/etc/doqd.conf; do
    [ -f "$config" ] || continue
    lan=$(awk '$1=="listen" {split($2,a,":"); print a[1]; exit}' "$config")
    [ -z "$lan" ] || break
   done
  fi
  printf '%s\n' "$lan" | awk -F. 'NF!=4{exit 1} {for(i=1;i<=4;i++)if($i!~/^[0-9]+$/||$i>255)exit 1; if($1==0||$1==127)exit 1}' || die 'для удаления укажите SDM_LAN_IP с LAN IPv4 роутера'
  exec "$runtime" uninstall --platform keenetic --lan-ip "$lan" --yes
 fi
 exec "$runtime" uninstall --yes
fi
if [ "$action" = install ]; then
 [ "$(id -u)" = 0 ] || die 'запустите от root'
 [ ! -e "$owner" ] && [ ! -e "$runtime" ] || die 'менеджер уже установлен; для обновления используйте --update'
fi
if [ "$action" = update ]; then
 [ "$#" = 0 ] || die 'обновление использует текущий LAN IPv4'
 [ "$(id -u)" = 0 ] || die 'запустите от root'
 [ -f "$owner" ] && [ -x "$runtime" ] || die 'установленный менеджер не найден'
fi
for cmd in awk uname sha256sum tar mktemp df; do command -v "$cmd" >/dev/null 2>&1 || die "нужна команда $cmd"; done
if command -v curl >/dev/null 2>&1; then
 downloader=curl
elif command -v wget >/dev/null 2>&1; then
 downloader=wget
else die 'для загрузки пакета нужен curl или wget с поддержкой HTTPS'; fi
case "$(uname -m)" in
 aarch64|arm64) arch=arm64;;
 armv7l|armv7*) arch=armv7;;
 x86_64|amd64) arch=amd64;;
 mips|mipsel|mipsle)
  command -v dd >/dev/null 2>&1 || die 'нужна команда dd'
  # ELF EI_DATA is byte 5. Compare the raw byte using the shell's printf.
  endian=$(dd if=/bin/sh bs=1 skip=5 count=1 2>/dev/null) || die 'не удалось прочитать заголовок /bin/sh'
  case "$endian" in
   "$(printf '\001')") arch=mipsle;;
   "$(printf '\002')") arch=mips;;
   *) die 'не определён порядок байтов MIPS';;
  esac;;
 *) die 'процессор не поддерживается';;
esac
expected=$(case "$platform-$arch" in
 keenetic-arm64) echo '759b2d334f2c60c1c886ad4e42522f0c2bc6c7eaa716507de2215bf16bd2defa';;
 keenetic-mips) echo '847673ff7e5fdd3ec2356082491237b1dcf9e779b267fa50f009ad1bc37e8d28';;
 keenetic-mipsle) echo 'ba55d310b6170457a46ed79f64c3d1cbf3ce2fcf9b0499877b13ce17484bb622';;
 openwrt-amd64) echo 'dca970aa5ce673ed798678206b19cd7e01c3fcb60a4198cfafe5709a02d42458';;
 openwrt-arm64) echo '0779334fdc56e25fb84f8b897f1a743e11ec79ae434b0a313b5efbefc9221a75';;
 openwrt-armv7) echo '50ed43ec4cf38e0901b88a215012be6f9a67a4ab019fa005a4fe45a3875d554c';;
 openwrt-mips) echo 'd48bef782bd790c13cf1cb2ed93b9e40dd46b33fe70034c9b2a62ddf14bb0166';;
 openwrt-mipsle) echo 'de34141b1e1ed9f926b2ebe2dcb868ab50838ac3b4b67494e8bfb0cc5d4a950b';;
 *) die 'для этой платформы и архитектуры нет пакета';;
esac)
lan=${SDM_LAN_IP:-${1:-}}
if [ "$platform" = keenetic ] && [ "$action" = install ]; then
 if [ -z "$lan" ] && command -v ip >/dev/null 2>&1; then
  for dev in br0 br-lan; do
   lan=$(ip -4 addr show dev "$dev" 2>/dev/null | awk '$1=="inet" {split($2,a,"/"); print a[1]; exit}')
   [ -z "$lan" ] || break
  done
 fi
 printf '%s\n' "$lan" | awk -F. 'NF!=4{exit 1} {for(i=1;i<=4;i++)if($i!~/^[0-9]+$/||$i>255)exit 1; if($1==0||$1==127)exit 1}' || die 'не определён LAN IPv4; укажите SDM_LAN_IP=192.168.1.1 перед sh'
elif [ "$platform" = openwrt ]; then
 [ "$#" = 0 ] || die 'для OpenWrt LAN IPv4 не нужен'
fi
free_tmp=$(df -Pk /tmp | awk 'NR==2{print $4}')
case "$free_tmp" in ''|*[!0-9]*) die 'не удалось проверить свободное место в /tmp';; esac
[ "$free_tmp" -ge 8192 ] || die 'нужно не менее 8 МиБ свободного места в /tmp'
temp=$(mktemp -d /tmp/smartdns-online.XXXXXX) || exit 1
trap 'rm -rf -- "$temp"' EXIT
trap 'exit 1' HUP INT TERM
name=smartdns-manager-v$VERSION-$platform-$arch.tar.gz
echo "SmartDNS Manager $VERSION: $platform / $arch"
# Existing DNS stays active throughout download and verification.
url=https://github.com/$REPO/releases/download/v$VERSION/$name
if [ "$downloader" = curl ]; then
 curl --proto '=https' --proto-redir '=https' -fLsS --connect-timeout 15 --max-time 180 --retry 2 "$url" -o "$temp/package.tar.gz"
else
 # OpenWrt's uclient-fetch validates certificates by default. Some BusyBox builds do not.
 case "$(LC_ALL=C wget --help 2>&1 || :)" in
  *'GNU Wget'*) wget --no-config --check-certificate=on --tries=3 -T 180 -O "$temp/package.tar.gz" "$url";;
  *--ca-certificate*) wget -T 180 -O "$temp/package.tar.gz" "$url";;
  *) die 'нужен wget с проверкой сертификатов HTTPS (uclient-fetch или wget-ssl)';;
 esac
fi || die 'пакет не скачан; проверьте интернет, время, сертификаты CA и доступ к GitHub'
actual=$(sha256sum "$temp/package.tar.gz" | awk '{print $1}')
[ "$actual" = "$expected" ] || die 'контрольная сумма не совпала; установка не начата'
mkdir "$temp/package"
tar -xzf "$temp/package.tar.gz" -C "$temp/package" || die 'пакет не распакован'
(cd "$temp/package" && sha256sum -c SHA256SUMS >/dev/null) || die 'внутренние файлы повреждены'
[ "$(cat "$temp/package/platform.txt")" = "$platform $arch" ] || die 'неверная платформа пакета'
[ "$("$temp/package/bin/smartdns-manager" -version)" = "SmartDNS Manager $VERSION" ] || die 'неверная версия или ABI'
if [ "$action" = check ]; then echo 'Пакет проверен. Службы и настройки не изменялись.'; exit 0; fi
if [ "$action" = update ]; then
 sh "$temp/package/install.sh" --update
elif [ "$platform" = keenetic ]; then
 sh "$temp/package/install.sh" --lan-ip "$lan"
else
 sh "$temp/package/install.sh"
fi
[ "$("$runtime" -version)" = "SmartDNS Manager $VERSION" ] || die 'версия установленного файла не совпадает с пакетом'
echo "Установлен SmartDNS Manager $VERSION"
