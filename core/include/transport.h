/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_TRANSPORT_H
#define SMARTDNS_TRANSPORT_H
#include "core.h"
#include <stdatomic.h>
#include <openssl/ssl.h>
#include <time.h>
#include <arpa/inet.h>

extern _Atomic bool stopping;

/* Keep numeric evidence only. Render it when writing a log or an API reply. */
struct tls_failure {
    const char *stage;
    unsigned long code;
    long verify;
    int category, system;
    unsigned alert;
};
struct tls_failure tls_failure_capture(SSL *,const char *,int,int,unsigned);
const char *tls_failure_text(const struct tls_failure *,char *,size_t);

enum dnssec_status { DNSSEC_UNKNOWN, DNSSEC_VALIDATING, DNSSEC_REJECTED, DNSSEC_LOCAL };

enum dnssec_test { TEST_WAIT, TEST_VALID, TEST_NO_AD, TEST_BOGUS, TEST_TIMEOUT, TEST_UNKNOWN };
struct dnssec_report {
    uint8_t result[3]; /* algorithms 13, 14, 15 */
    bool extended,observed_ad;
};
struct reply_window {
    uint16_t mean, reserve;
    uint32_t until;
};
struct quic_sample {
    unsigned rtt_ms, lost, retransmits;
    uint16_t type,reply_ms;
    bool measured,ipv6;
};
struct quic_counters { atomic_uint observed, late, last_lag_ms, retransmits; };
extern struct quic_counters quic_counters;
bool matching_response(const uint8_t *,size_t,const uint8_t *,size_t);
bool quic_diagnostics(void);
struct late_stats {
    unsigned observed, late, bins[6], estimated, reserve;
    uint64_t until;
};
enum {
    QUIC_WARM_MS=350, QUIC_COLD_MS=600, QUIC_SETUP_MS=400,
    ATTEMPT_CAP_MS=750, NEXT_SERVER_MS=250,
    REPLY_HOLD_S=30, LATE_FADE_MS=90000
};
static inline unsigned late_window(const struct late_stats *s,uint64_t now) {
    if (now>=s->until) return 0;
    uint64_t remaining=s->until-now;
    return remaining>=LATE_FADE_MS ? s->reserve : (unsigned)(s->reserve*remaining/LATE_FADE_MS);
}
static inline bool quic_learns(uint16_t type) {
    return type==1 || type==28 || type==65 || type==43 || type==48;
}
unsigned quic_reserve(const char *,uint16_t,uint64_t);
void quic_history(void (*emit)(void *,const char *,uint16_t,const struct late_stats *),void *);

/* A slow reply or a timeout protects the next requests for 30 seconds.
 * Ordinary fast samples continue to update the mean independently. */
static inline void reply_sample(struct reply_window *w,unsigned ms,bool timeout,uint64_t now) {
    if (!ms || ms>3000) return;
    if (!timeout) w->mean=w->mean ? (3*w->mean+ms+2)/4 : ms;
    unsigned reserve=timeout ? ms+150 : ms+ms/4;
    if (reserve>QUIC_COLD_MS) reserve=QUIC_COLD_MS;
    if (reserve>QUIC_WARM_MS && (now/1000>=w->until || reserve>=w->reserve)) {
        w->reserve=reserve;
        w->until=now/1000+REPLY_HOLD_S+1;
    }
}
/* Preserve the next attempt's share for both new and reused connections. */
static inline unsigned quic_window(bool ready,unsigned reserve,unsigned connect_ms,
                                   unsigned latency,uint64_t left,uint64_t fair) {
    uint64_t desired=reserve>QUIC_WARM_MS ? reserve : QUIC_WARM_MS;
    if (!ready) {
        uint64_t setup=connect_ms>QUIC_SETUP_MS ? connect_ms : QUIC_SETUP_MS;
        unsigned reply_floor=QUIC_COLD_MS-QUIC_SETUP_MS;
        desired=setup+(latency>reply_floor ? latency : reply_floor);
        if (desired>ATTEMPT_CAP_MS) desired=ATTEMPT_CAP_MS;
    }
    uint64_t cap=left>NEXT_SERVER_MS ? left-NEXT_SERVER_MS : fair;
    return cap<desired ? (unsigned)cap : (unsigned)desired;
}
struct upstream_health {
    struct reply_window replies[3];
    struct quic_sample wire;
    struct dnssec_report report;
    uint64_t probe_due, extended_after;
    char probe_ip[INET6_ADDRSTRLEN];
    bool extended_pending;
    struct tls_failure tls_error, probe_error;
    time_t probe_error_at;
    bool probe_error_active;
    uint8_t http_version, probe_http_version;
    uint64_t watchdog_until_ms;
    bool watchdog_ok;
    uint64_t checks, failures, latency_ms, timeouts, observed_ms;
    unsigned connect_ms, exchange_ms, probe_average_ms, success_ms, setup_ms, reply_ms;
    uint8_t probe_samples, faster_probes;
    bool timed_out, reused, connected, certificate_error;
    time_t checked, last_success, last_failure;
    bool failed;
    enum dnssec_status dnssec;
    uint64_t dnssec_until, dnssec_retry;
};
static inline enum dnssec_status upstream_dnssec_status(const struct upstream_health *h,uint64_t now) {
    return now<h->dnssec_until ? h->dnssec : DNSSEC_UNKNOWN;
}
struct address_timing {
    uint64_t started_unix_ms;
    uint16_t local_port, remote_port;
    char ip[INET6_ADDRSTRLEN];
    unsigned timeout_ms, tcp_ms, tls_ms, exchange_ms;
    bool open, cancelled;
};
struct exchange_trace {
    /* 16 bootstrap addresses, a reused connection and one fresh retry. */
    struct address_timing addresses[18];
    unsigned count, timeout_ms;
};
struct upstream_url;
struct upstream {
    struct exchange_trace *trace; /* borrowed for one journalled request */
    const char *url;
    struct upstream_url *url_storage;
    char host[256], port[6];
    uint16_t path_offset;
    enum { DNS_DOQ, DNS_DOT, DNS_DOH, DNS_DOH3, DNS_UDP, DNS_TCP } protocol;
    SSL *tls;
    int fd;
    void *quic;
    uint16_t quic_port;
    char addresses[16][INET6_ADDRSTRLEN];
    size_t address_count;
    uint64_t address_expires, last_used;
    struct upstream_health health;
    bool short_idle, public_only;
    /* Only adaptive client attempts with a fallback split their deadline. */
    bool reserve_reply;
    uint8_t ai_tls_uses;
    unsigned isolation_mark;
};
/* The path already lives in url. An offset survives worker/session copies. */
static inline const char *upstream_path(const struct upstream *s) {
    return s->url ? s->url+s->path_offset : "";
}
/* Only the regular slot keeps a proven DNS-AI TLS session for 90 s.
 * A parallel burst must not pin all its extra sockets for that long. */
unsigned quic_idle_ms(const void *state);
static inline unsigned upstream_idle_ms(const struct upstream *s, bool extra_slot) {
    unsigned limit=!extra_slot && (!s->short_idle || s->ai_tls_uses>=2) ? 90000U :
                   s->ai_tls_uses>=2 ? 45000U : 12000U;
    unsigned peer=s->quic ? quic_idle_ms(s->quic) : limit;
    return peer<limit ? peer : limit;
}
static inline uint64_t quic_setup_deadline(uint64_t now,uint64_t end) {
    uint64_t reserve=end>now ? (end-now)/4 : 0;
    return end-(reserve<150 ? reserve : 150);
}
static inline uint64_t family_delay(uint64_t now,uint64_t end) {
    uint64_t delay=end>now ? (end-now)/3 : 0;
    return delay<200 ? delay : 200;
}
#define SDM_ISOLATION_BIT 0x01000000U
#define SDM_ISOLATION_ACTIVE "/opt/var/run/smartdns-dns-isolated"
#define SDM_ISOLATION_V4 SDM_ISOLATION_ACTIVE ".4"
#define SDM_ISOLATION_V6 SDM_ISOLATION_ACTIVE ".6"
unsigned dns_isolation_mark(bool v6);
int dns_mark_upstream(int fd, const char *ip, unsigned *applied_mark);
bool dns_answer_addresses(const uint8_t *wire,size_t size,
                          char found[16][INET6_ADDRSTRLEN],size_t *count,uint32_t *ttl,
                          bool public_only);
struct pool_choice {
    size_t index;
    uint64_t switched_ms;
    const char *reason;
};
void upstream_select_health(struct pool_choice *choice, struct upstream_health **samples,
                            size_t count, size_t measured, uint64_t now);
void upstream_select(struct pool_choice *choice, struct upstream *servers, size_t count,
                     size_t measured, uint64_t now);
struct bootstrap_servers {
    const char **addresses;
    size_t count;
};
void upstream_key(const struct upstream *, char key[2048]);
int group_upstream_init(struct upstream *server, const char *url);
bool group_dns_loop(const struct upstream *server, unsigned listener);
int upstream_init(struct upstream *server, const char *url);
/* Retain the immutable URL after copying an upstream with independent ownership. */
void upstream_retain_url(struct upstream *server);
void upstream_free(struct upstream *server);
void upstream_disconnect(struct upstream *server);
int transport_init(const char *cafile);
void transport_cleanup(void);
void transport_release_client(void);
SSL_CTX *transport_tls_context(void);
uint64_t dns_now_ms(void);
#include <poll.h>
struct dns_task {
    void *validation,*scope;
    void (*notify)(struct dns_task *);
    bool flush;
    struct {
        uint64_t at;
        void (*callback)(void *);
        void *arg;
    } alarm;
    int (*suspend)(struct pollfd *,nfds_t,int);
};
extern _Thread_local struct dns_task *dns_current;
int dns_poll(struct pollfd *,nfds_t,int);
int dns_wait(int fd, short events, uint64_t deadline);
void dns_on_wait(uint64_t at,void (*callback)(void *),void *arg);
uint64_t dns_wait_slice(uint64_t now,uint64_t remaining);
void dns_set_cancel_fd(int fd);
bool dns_cancelled(void);
/* A validated SERVFAIL/REFUSED reply is available in answer. Other nonzero
 * returns denote a failed transport or invalid packet, with no usable reply. */
enum { UPSTREAM_DNS_ERROR = 1, UPSTREAM_PEER_CLOSED = -3, UPSTREAM_STREAM_REJECTED = -4 };
bool upstream_recovery_probe(struct upstream *,const struct bootstrap_servers *,
                             uint8_t answer[DNS_MAX_PACKET],uint64_t deadline);
void delegation_clear(void);
void delegation_prune(void);
int upstream_exchange(struct upstream *server, const struct bootstrap_servers *bootstrap,
                      const char *cafile, const uint8_t *query, size_t length,
                      uint8_t answer[DNS_MAX_PACKET], size_t *answer_length,
                      uint64_t deadline);
int bootstrap_exchange(const char *server, const uint8_t *query, size_t length,
                       uint8_t answer[DNS_MAX_PACKET], size_t *answer_length, uint64_t deadline);
int bootstrap_exchange_udp(const char *server, const uint8_t *query, size_t length,
                       uint8_t answer[DNS_MAX_PACKET], size_t *answer_length);
int quic_exchange(struct upstream *server, const char *ip,
                 const uint8_t *query, size_t length,
                 uint8_t *answer, size_t *answer_length, uint64_t deadline);
void quic_close(void *state);
void quic_maintain(struct upstream *server);
#endif
