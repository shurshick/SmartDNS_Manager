/* SPDX-License-Identifier: MIT */
#ifndef SDM_BOOTSTRAP_H
#define SDM_BOOTSTRAP_H
/* Order matters. Preserve the installer recovery order and legacy spellings. */
#define BOOT_CF "1.1.1.1"
#define BOOT_GOOGLE "8.8.8.8"
#define BOOT_YANDEX "77.88.8.8"
#define BOOT_CF6 "2606:4700:4700::1111"
#define BOOT_GOOGLE6 "2001:4860:4860::8888"
#define BOOT_V4 BOOT_CF, BOOT_GOOGLE
#define BOOT_V6 "[" BOOT_CF6 "]:53", "[" BOOT_GOOGLE6 "]:53"
#define BOOT_DEFAULTS BOOT_V4, BOOT_V6
#define BOOT_RECOVERY BOOT_CF ":53", BOOT_YANDEX ":53", BOOT_GOOGLE ":53"
#define BOOT_INSTALL BOOT_YANDEX ":53", BOOT_YANDEX ":1253", BOOT_GOOGLE ":53", BOOT_CF ":53", BOOT_V6
#endif
