#ifndef LIBUCONTEXT_BITS_H
#define LIBUCONTEXT_BITS_H

/*
 * The MIPS assembly backend saves GPRs as 32-bit words at a 4-byte stride
 * (MCONTEXT_GREGS + reg * REG_SZ, REG_SZ=4), including the stack pointer at
 * word index 29. Keep the C view identical so trim_stack reads the real SP.
 */
typedef unsigned long libucontext_greg_t, libucontext_gregset_t[32];

typedef struct {
	unsigned regmask, status;
	unsigned long long pc;
	unsigned long gregs[32];
	unsigned long long fpregs[32];
	unsigned ownedfp, fpc_csr, fpc_eir, used_math, dsp;
	unsigned long long mdhi, mdlo;
	unsigned long hi1, lo1, hi2, lo2, hi3, lo3;
} libucontext_mcontext_t;

typedef struct {
	void *ss_sp;
	size_t ss_size;
	int ss_flags;
} libucontext_stack_t;

typedef struct libucontext_ucontext {
	unsigned long uc_flags;
	struct libucontext_ucontext *uc_link;
	libucontext_stack_t uc_stack;
	libucontext_mcontext_t uc_mcontext;
} libucontext_ucontext_t;

#endif
