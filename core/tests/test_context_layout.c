/* SPDX-License-Identifier: MIT */
/* Verifies that the saved stack pointer exposed by libucontext matches the
 * stack actually used by the architecture backend, and that ARMv7 VFP
 * callee-saved registers survive a context switch. */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <libucontext/libucontext.h>

static libucontext_ucontext_t mainctx, child;
static void child_body(void) {
    libucontext_swapcontext(&child, &mainctx);
}

static uintptr_t saved_sp(const libucontext_ucontext_t *c) {
#if defined(__x86_64__)
    return (uintptr_t)c->uc_mcontext.gregs[REG_RSP];
#elif defined(__aarch64__)
    return c->uc_mcontext.sp;
#elif defined(__arm__)
    return c->uc_mcontext.arm_sp;
#elif defined(__mips__)
    _Static_assert(offsetof(libucontext_ucontext_t, uc_mcontext.gregs[29]) == 156,
                   "MIPS gregs layout must match arch/mips/defs.h");
    return (uintptr_t)c->uc_mcontext.gregs[29];
#else
#error Unsupported architecture
#endif
}

#if defined(__arm__)
static double vfp_main[8] = {1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5};
static double vfp_child_in[8] = {-1.5, -2.5, -3.5, -4.5, -5.5, -6.5, -7.5, -8.5};
static double vfp_after_main[8];
static double vfp_after_child[8];
static void vfp_child(void) {
    __asm__ volatile("vldmia %0, {d8-d15}" :: "r"(vfp_child_in) : "memory");
    libucontext_swapcontext(&child, &mainctx);
    __asm__ volatile("vstmia %0, {d8-d15}" :: "r"(vfp_after_child) : "memory");
    libucontext_swapcontext(&child, &mainctx);
}
#endif

int main(void) {
    char stack[65536] __attribute__((aligned(16)));
    libucontext_getcontext(&child);
    child.uc_stack.ss_sp = stack;
    child.uc_stack.ss_size = sizeof(stack);
    child.uc_link = NULL;
    libucontext_makecontext(&child, child_body, 0);
    libucontext_swapcontext(&mainctx, &child);
    uintptr_t sp = saved_sp(&child);
    /* A leaf child may use no frame, leaving SP exactly at the initial top. */
    assert(sp >= (uintptr_t)stack && sp <= (uintptr_t)stack + sizeof(stack));
#if defined(__arm__)
    memset(vfp_after_main, 0, sizeof(vfp_after_main));
    memset(vfp_after_child, 0, sizeof(vfp_after_child));
    libucontext_getcontext(&child);
    child.uc_stack.ss_sp = stack;
    child.uc_stack.ss_size = sizeof(stack);
    child.uc_link = NULL;
    libucontext_makecontext(&child, vfp_child, 0);
    __asm__ volatile("vldmia %0, {d8-d15}" :: "r"(vfp_main) : "memory");
    libucontext_swapcontext(&mainctx, &child);
    __asm__ volatile("vstmia %0, {d8-d15}" :: "r"(vfp_after_main) : "memory");
    assert(memcmp(vfp_after_main, vfp_main, sizeof(vfp_main)) == 0);
    libucontext_swapcontext(&mainctx, &child);
    assert(memcmp(vfp_after_child, vfp_child_in, sizeof(vfp_child_in)) == 0);
#endif
    return 0;
}
