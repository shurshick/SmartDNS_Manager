/* SPDX-License-Identifier: MIT */
/* Regression: dns_wait must reject a resume that occurs after its deadline. */
#include "transport.h"
#include <assert.h>
#include <time.h>
#include <unistd.h>

static int delay_ms;
static int fake_suspend(struct pollfd *set, nfds_t count, int ms) {
    (void)ms;
    uint64_t start = dns_now_ms();
    while (dns_now_ms() - start < (uint64_t)delay_ms) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    if (count && set) set[0].revents = POLLIN;
    return 1;
}

int main(void) {
    int fds[2];
    assert(!pipe(fds));
    assert(write(fds[1], "x", 1) == 1);
    struct dns_task task = {.suspend = fake_suspend};
    dns_current = &task;
    delay_ms = 0;
    assert(dns_wait(fds[0], POLLIN, dns_now_ms() + 1000) == 0);
    delay_ms = 30;
    assert(dns_wait(fds[0], POLLIN, dns_now_ms() + 10) == -1);
    dns_current = NULL;
    close(fds[0]);
    close(fds[1]);
    return 0;
}
