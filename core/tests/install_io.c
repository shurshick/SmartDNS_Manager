/* SPDX-License-Identifier: MIT */
/* Intercept publication in util.c only, including on cross-linkers without --wrap. */
#define rename test_rename
#define fchmod test_fchmod
#include "../../manager/src/util.c"
