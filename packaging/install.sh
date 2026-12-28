#!/bin/sh
set -eu
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$HERE"
sha256sum -c SHA256SUMS >/dev/null || { echo 'Пакет повреждён' >&2; exit 1; }
PLATFORM=$(awk '{print $1}' platform.txt)
chmod 755 bin/smartdns-manager
mode=install
if [ "${1:-}" = --update ]; then mode=update; shift; fi
if [ "$mode" = install ] && [ "$PLATFORM" = keenetic ] && [ -t 0 ]; then
  explicit=0
  for arg do case "$arg" in --priority|--home-profile) explicit=1;; esac; done
  if [ "$explicit" = 0 ]; then
    printf '%s\n' 'Приоритет SmartDNS добавляет локальный DoT в системный профиль Keenetic. Другие DoH/DoT сохраняются и тоже могут получать запросы.' 'При отказе роутер возвращается к штатному DNS.'
    printf 'Включить приоритет SmartDNS? [y/N]: '
    IFS= read -r choice || exit 1
    case "$choice" in y|Y|yes|да|Да) set -- "$@" --priority;; n|N|no|нет|Нет|'') :;; *) echo 'Неверный выбор' >&2; exit 2;; esac
  fi
fi
exec "$HERE/bin/smartdns-manager" "$mode" --package "$HERE" --platform "$PLATFORM" "$@"
