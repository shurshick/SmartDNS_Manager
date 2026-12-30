# Сторонние компоненты SmartDNS Manager

Начиная с [v0.12.0](https://github.com/shurshick/SmartDNS_Manager/releases/tag/v0.12.0) условия для новых материалов SmartDNS Manager приведены в [SDM-PL-1.0](../LICENSE). Для ранее опубликованного под MIT кода сохраняются условия MIT. Полный текст MIT и прежнее уведомление об авторстве находятся в `third_party/licenses/SmartDNS-Manager-MIT.txt` в исходниках и `licenses/SmartDNS-Manager-MIT.txt` в платформенных пакетах. В готовом пакете один исполняемый файл. Тестовые зависимости перечислены отдельно ниже.

При распространении производной версии по SDM-PL-1.0 добавьте в этот файл раздел «Заимствования из SmartDNS Manager». Для каждой записи укажите источник (путь, ссылку или другое точное описание), известную версию или ревизию, место использования в вашей версии и суть изменений. Это касается и переработанных тестов и документации. См. [раздел 4 лицензии](../LICENSE).

| Компонент | Версия | Лицензия и источник |
|---|---|---|
| LobeHub Icons (значки четырёх групп ИИ) | 1.107.0 | MIT, https://github.com/lobehub/lobe-icons |
| Natural Earth (силуэт карты мира) | 1:110m, набор v5.1.2 | [Public domain](https://www.naturalearthdata.com/about/terms-of-use/), [геометрия суши](https://github.com/nvkelso/natural-earth-vector/blob/v5.1.2/geojson/ne_110m_land.geojson) |
| OpenSSL | 3.5.10 | Apache-2.0, https://github.com/openssl/openssl/tree/openssl-3.5.10 |
| ngtcp2 | 1.27.1 | MIT, https://github.com/ngtcp2/ngtcp2/tree/v1.27.1 |
| nghttp2 | 1.72.0 | [MIT](../third_party/licenses/nghttp2-MIT.txt), https://github.com/nghttp2/nghttp2/tree/v1.72.0 |
| nghttp3 | 1.20.0 | MIT, https://github.com/ngtcp2/nghttp3/tree/v1.20.0 |
| puff | 2.3 из zlib 1.3.2 | Zlib, https://github.com/madler/zlib/tree/v1.3.2/contrib/puff |
| json-c | 0.19 + исправления | MIT, [f291fa8](https://github.com/json-c/json-c/pull/936), [2094974](https://github.com/json-c/json-c/commit/2094974201fc75b07673110cc40a3e144cbd3b0d), [e0a1735](https://github.com/json-c/json-c/commit/e0a173518f20640511def9842cea33183ddfe992) |
| libunbound | 1.26.3 | [BSD-3-Clause](../third_party/licenses/Unbound-BSD.txt), https://nlnetlabs.nl/downloads/unbound/unbound-1.26.3.tar.gz, [локальный патч](../third_party/patches/unbound-sdm.inc) |
| libucontext | 1.3.2 | [ISC](../third_party/licenses/libucontext-ISC.txt), [исходники](https://github.com/kaniini/libucontext/tree/libucontext-1.3.2), [локальные изменения](../third_party/libucontext/README.md) |
| musl | из Zig 0.12.1 | MIT, https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT |
| Компоненты Zig | 0.12.1 | MIT, https://github.com/ziglang/zig/tree/0.12.1 |
| Mozilla CA bundle | 2026-12-03 | MPL-2.0, https://curl.se/docs/caextract.html |
| RussiaFancyLists | начальный снимок и каталог HOSTS | MIT, [уведомление поставщика](../third_party/licenses/RussiaFancyLists-MIT.txt) |
| ImMALWARE / dns.malw.link | совместимость с источником HOSTS | [Сохранённое уведомление MIT](../third_party/licenses/ImMALWARE-MIT.txt) |
| Оформление веб-интерфейса | ранее использованные элементы | MIT, сохранённое уведомление keenetic-doq-web-MIT.txt |

OpenSSL, ngtcp2, nghttp2, nghttp3, json-c, libunbound, libucontext и musl статически включены в исполняемый файл. Код примера ngtcp2 сохраняет отдельное MIT-уведомление. Для json-c применены три исправления из официального проекта. Файлы патчей и исходные архивы проверяются по закреплённым SHA-256.

Тексты лицензий доступны в [LICENSE](../LICENSE) и [third_party/licenses](../third_party/licenses) в исходниках, а также в `LICENSE` и `licenses/` готового пакета. Исходный PEM доступен отдельно в `core/certs/roots.pem` в репозитории и в архиве исходников соответствующей версии. В платформенных пакетах тот же набор корневых сертификатов встроен в бинарник в формате DER для резервного использования. Можно использовать внешнюю копию через SSL_CERT_FILE. Сначала используются доступные системные сертификаты. Сертификаты проверяются, отключение TLS-проверки не предусмотрено.

### Дополнительные уведомления

В [components-NOTICES.txt](../third_party/licenses/components-NOTICES.txt) собраны авторские уведомления из исходников json-c, nghttp2, nghttp3 и ngtcp2. В состав nghttp3 входит sfparse с декодером UTF-8 Бьёрна Хёрманна (MIT). Для кода PCG в ngtcp2 доступны Apache-2.0 или MIT, здесь выбран вариант MIT. В пакетах этот файл находится в каталоге `licenses/` начиная с версии 0.10.0.

Встроенный снимок HOSTS взят из [RussiaFancyLists](https://github.com/Noktomezo/RussiaFancyLists). Адреса внешних DNS и ссылки на подписки, включая [AstraCat](https://github.com/ASTRACAT2022/host-DNS), приведены для настройки. Загружаемые списки и услуги регулируются условиями их поставщиков. Лицензия на графику не даёт прав на товарные знаки.

### Только для тестов

[Стенд интеграционных тестов](../core/integration/go.mod) собирается отдельно. Исходники этих модулей и тестовый исполняемый файл в пакеты роутера не входят.

| Модуль | Версия | Лицензия |
|---|---|---|
| miekg/dns | 1.1.74 | [BSD-3-Clause](https://github.com/miekg/dns/blob/v1.1.74/LICENSE) |
| quic-go | 0.67.0 | [MIT](https://github.com/quic-go/quic-go/blob/v0.67.0/LICENSE) |
| quic-go/qpack | 0.6.0 | [MIT](https://github.com/quic-go/qpack/blob/v0.6.0/LICENSE.md) |
| golang.org/x/crypto | 0.62.0 | [BSD-3-Clause](https://github.com/golang/crypto/blob/v0.62.0/LICENSE) |
| golang.org/x/net | 0.65.0 | [BSD-3-Clause](https://github.com/golang/net/blob/v0.65.0/LICENSE) |
| golang.org/x/sys | 0.51.0 | [BSD-3-Clause](https://github.com/golang/sys/blob/v0.51.0/LICENSE) |
| golang.org/x/text | 0.45.0 | [BSD-3-Clause](https://github.com/golang/text/blob/v0.45.0/LICENSE) |

### Установка

Компилятор Zig и исходники приложения на роутер не устанавливаются. Исходные сертификаты и лицензионные уведомления устанавливаются в каталог данных менеджера. Исторические Go-исходники и относящиеся к ним уведомления сохранены отдельно локально.

## Onest

Onest variable (Latin, Cyrillic), @fontsource-variable/onest 6.0.1, SIL Open Font License 1.1. See licenses/Onest-OFL.txt.
