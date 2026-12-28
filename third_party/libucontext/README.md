# libucontext 1.3.2

Source [kaniini/libucontext](https://github.com/kaniini/libucontext/archive/refs/tags/libucontext-1.3.2.tar.gz). SHA-256 `4faf1838a15d61efe27ddac24fded2c290929eb3a1fefc72f952ae96d5bda006`. See [ISC notice](../licenses/libucontext-ISC.txt).

Only the common headers and Linux x86_64, aarch64, arm and mips backends are included. The core builds the native context API directly with its target compiler. No signals or thread migration. The ARM assembly uses the integrated assembler literal syntax. The ARM swap routine uses scratch r2 instead of clobbering LR and r4 before saving the old context. The MIPS gregs array uses 32-bit `unsigned long` slots matching the assembly layout (`REG_SZ=4`, SP at ucontext offset 156) on both endians. Recheck ARM VFP preservation and the MIPS layout on any import.
