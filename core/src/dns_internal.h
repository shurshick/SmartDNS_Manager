/* SPDX-License-Identifier: MIT */
#ifndef SDM_DNS_INTERNAL_H
#define SDM_DNS_INTERNAL_H

#include "core.h"
#include "cache.h"
#include "ai_runtime.h"
#include "transport.h"
#include "telemetry.h"
#include "manager.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <locale.h>
uint64_t clock_us(clockid_t clock);

struct named_pool {
    size_t index[64],count;
    struct pool_choice choice;
    struct upstream_health *samples;
};
enum { PROFILE_ENDPOINTS=128, PRIMARY_PAUSE_MS=15000, RESERVE_FRESH_MS=60000 };
/* Shared only under health_lock. Indices are relative to this profile. */
struct recovery {
    uint64_t token,due,prefer_until;
    unsigned next,count,busy,winner;
    bool down,previous,waiting,incomplete;
    uint8_t order[PROFILE_ENDPOINTS];
};
enum profile_dnssec { PROFILE_VALIDATE, PROFILE_SERVER, PROFILE_OFF };
bool query_do(uint8_t *,size_t,size_t);
struct named_profile {
    enum profile_dnssec dnssec_mode;
    struct recovery search;
    char id[49];
    struct named_pool pool[2];
    struct named_profile *next;
};
struct group_health {
    char *url, *key;
    bool public_only,wait_on_timeout,named,default_probe,validated_profile;
    struct upstream_health status;
    uint64_t instance, retry_after; /* UINT64_MAX while a recovery exchange owns the endpoint. */
};
/* Built once by the root and shared read-only until all workers stop. */
struct dns_settings {
    char listen[320], hosts[4096], cafile[4096];
    char bootstrap[16][320], ntp[32][DNS_MAX_NAME];
};
struct configuration {
    struct configuration *shared;
    const struct dns_settings *settings;
    const char *bootstrap_addresses[16];
    size_t bootstrap_count;
    struct upstream *upstreams, *fallbacks, *gateways;
    struct group_health *group_servers; /* Owned by the root configuration. */
    size_t group_server_count;
    struct named_profile *profiles;
    uint64_t group_revision, next_group_instance;
    uint64_t startup_probe_until; /* Immutable after workers start. */
    size_t upstream_count, fallback_count, gateway_count;
    bool prefer_fast, gateway_prefer_fast;
    struct pool_choice choices[3];
    /* Root only, protected by health_lock. */
    struct recovery search;
    uint64_t retry_after;
    size_t recovery_cursor;
    bool recovery_inflight, previous_profile_failure;
    bool gateway_mode, gateway_local, gateway_fallback;
    enum profile_dnssec dnssec_mode;
    bool ordinary_stale, ordinary_error, ordinary_wait, validation_refused;
    bool confirmed_refusal,refusal_hit;
    unsigned failure_ede;
    const char *stale_status;
    struct dns_cache cache;
    size_t cache_size;
    struct telemetry *telemetry; /* Owned by the root configuration. */
    const char *ai_note;
    const char *ptr_cache;
    unsigned refresh_latency_ms;
    bool count_client_attempts,watchdog_query,refresh_safe,refresh_saved;
    uint64_t refresh_id;
    bool ai_request,ai_attempted,attempt_timeout,attempt_short;
    uint64_t dominant_queue_ms; /* Ready-queue wait, when it consumed most of this route's deadline. */
    bool queue_short,queue_timeout;
    const char *last_path, *last_rule, *last_source, *last_group, *last_upstream;
    char rule_copy[DNS_MAX_NAME],source_copy[256],group_copy[256],exclusion_copy[DNS_MAX_NAME];
    uint64_t generation;
    uint32_t max_ttl;
    size_t ntp_count;
    struct json_object *attempts;
    bool shared_reply,validator_deferred;
    bool coalesced;
    unsigned coalesce_group;
    unsigned validator_ticket;
    const char *last_origin;
    uint64_t request_deadline,ptr_limit,validator_wait_ms;
    char upstream_copy[2048];
};

static inline struct configuration *shared_config(struct configuration *c) { return c->shared ? c->shared : c; }

/* One process-wide instance in main.c. Hosts and routes are published under
 * hosts_lock. cache_lock protects the cache, in-flight work and AI circuits.
 * Do not hold these locks over transport I/O. */
extern _Atomic bool stopping, reloading, routing;
extern pthread_rwlock_t hosts_lock;
extern pthread_mutex_t cache_lock;
/* Per-profile counters; never retain client names here. */
struct ai_stats {
    struct ai_quality quality; /* Reset only on a primary route change. */
    uint64_t transport, refused, servfail, protected_dns, standby, stale, exhausted, service, skipped;
    uint64_t wake_ms, queue_expired, timeouts;
};
/* Allocate when a profile is first configured. Retain its counters across
 * route changes and removal, and keep the pointer stable until shutdown.
 * State is guarded by cache_lock; the failure sample remains lazy. */
struct ai_profile_state {
    struct ai_runtime circuit;
    struct ai_stats stats;
    struct ai_failures *failure;
};
extern struct ai_profile_state *ai_states[DNS_AI_PROFILE_COUNT];
extern pthread_mutex_t telemetry_lock;
extern pthread_mutex_t health_lock;

enum { GROUP_DEFERRED = -2, GROUP_CLIENT_TIMEOUT_MS = 4000 };
/* Queue time, all pools and any DS checks share one client budget. */
enum {
    PTR_CLIENT_MS=1500, NORMAL_CLIENT_MS=3000, NORMAL_FOLLOWER_MS=2250,
    PROFILE_COLD_FLOOR_MS=250, PTR_ATTEMPTS=3, GATEWAY_ATTEMPTS=4
};
/* Leave time for delivery. Followers may spend 15 ms of that margin waiting
 * for the owner to publish the final result, but never start another exchange. */
static inline uint64_t ai_deadline(uint64_t started,bool follower) {
    return started+AI_EXCHANGE_MS+(follower ? 15 : 0);
}
static inline bool ai_short_idle(const struct upstream *server) {
    /* A quick handshake may still be followed by a costly first answer. */
    return server->health.connect_ms<350 && server->health.latency_ms<350;
}
/* Copy at most the ordinary retry budget while HOSTS is pinned. No pointer
 * into configuration or a previous generation survives a network call. */
static inline bool short_queued_ptr(const struct configuration *c,bool ptr) {
    return ptr && c->dominant_queue_ms && c->request_deadline<=dns_now_ms()+PROFILE_COLD_FLOOR_MS;
}
struct named_plan {
    uint16_t qtype;
    char *url[PROFILE_ENDPOINTS];
    struct reply_window window[PROFILE_ENDPOINTS];
    unsigned connect[PROFILE_ENDPOINTS];
    bool failed[PROFILE_ENDPOINTS];
    size_t split;
    bool reserve_first;
    char id[49];
    uint64_t revision;
    size_t count;
    bool ptr,waiting,finished,security_rejected,recovered;
    enum profile_dnssec dnssec_mode;
};
extern atomic_bool recovery_pending;
bool recovery_step(struct configuration *,uint8_t *);
void recovery_start(struct configuration *,struct named_profile *,uint64_t);
void recovery_clear(struct recovery *);
int recovery_wait(bool,uint64_t,uint64_t *);
uint64_t attempt_budget(bool,unsigned,uint64_t,size_t,bool);
enum job_priority { JOB_AI, JOB_NORMAL, JOB_PTR, JOB_PROBE };
struct dns_job {
    struct dns_flight *waiting,*owner;
    enum job_priority priority;
    int fd;
    bool tcp,probe,share_ptr,watchdog,validator_wait;
    unsigned pool,tcp_queries,ai_profile,validator_ticket;
    uint64_t validator_wait_ms;
    size_t index,size;
    uint64_t received_us,prequeue_us,socket_us;
    uint64_t refresh_id,group_revision,tcp_deadline,started,resume_at,queued_at,queue_ms,deferred_ms;
    uint8_t *query;
    struct sockaddr_storage peer;
    socklen_t peer_size;
};
struct control_context {
    struct worker_pool *pool;
    int listener;
    struct configuration *config,*inspector;
    struct host_table *hosts;
};
enum { WORKER_COUNT=4, WORKER_MAX=16, PTR_BASE=2, JOB_LIMIT=128, QUEUE_BYTES=256*1024 };
struct worker_pool {
    pthread_mutex_t mutex;
    struct dns_job jobs[JOB_LIMIT];
    size_t count,bytes,waiting_count,waiting_bytes;
    unsigned active_normal,active_ptr,active_ai,normal_limit;
    unsigned live,peak,expansions,max_ready,resource_limit;
    uint64_t wait_total,dispatched,max_wait,rejected,next_check,shrink_at,resource_at;
    uint64_t received[2],timestamped[2];
    uint64_t cpu_ticks,idle_ticks,last_growth_us,max_growth_us,max_prequeue_us,max_socket_us,prequeue_samples;
    bool reserve_ai;
    struct configuration *seed;
    struct dns_worker *workers;
    int reuse[2];
    bool shutdown;
    struct configuration *root;
    struct host_table *hosts;
};
struct dns_worker {
    struct worker_pool *pool;
    struct configuration *config;
    unsigned number;
    pthread_t thread;
    bool retire,exited;
    struct dns_loop *loop;
    struct continuation *task;
    uint8_t *frame;
};
/* The listener owns incomplete TCP frames and idle keep-alives. Workers get
 * only complete questions and return the connection after writing a reply. */
enum { TCP_INPUTS=64, TCP_BUFFER_LIMIT=256*1024 };
struct tcp_peer {
    int fd;
    unsigned queries;
    uint64_t deadline;
};
struct tcp_input {
    struct tcp_peer peer;
    uint64_t expires,started,received_us,socket_us;
    size_t size,used;
    uint8_t header[2],*data;
    bool writing;
};
struct tcp_inputs {
    struct tcp_input slots[TCP_INPUTS];
    size_t count,bytes;
};

/* config.c */
int core_validate_file(const char *path);
void profile_local_literal(struct upstream_health *,const char *host);
void free_group_servers(struct group_health *list, size_t count);
void free_named_profiles(struct named_profile *p);
void config_free(struct configuration *c);
int copy_value(char *to, size_t capacity, const char *from);
int sdm_config_read(const char *path, struct configuration *c);
struct configuration *clone_config(struct configuration *root);
void free_clone(struct configuration *copy);

/* routing.c */
struct group_health *find_group_server(struct group_health *list,size_t count,const char *key);
J *read_ai_state(const char *hosts_path);
void apply_ai_state(struct host_table *hosts, J *state, bool load_routes);
void load_ai_routes(const char *hosts_path, struct host_table *hosts);
struct named_profile *named_find(struct named_profile *p,const char *id);
void named_sample(struct configuration *root,size_t index,bool probe);
int update_group_servers(struct configuration *c,const struct host_table *hosts);
int refresh_ai_routes(struct configuration *c,struct host_table *hosts);

/* health.c */
bool network_unavailable(struct configuration *,uint64_t);
void network_snapshot(struct json_object *result);
union probe_target { struct sockaddr sa; struct sockaddr_in v4; struct sockaddr_in6 v6; };
enum { PROBE_TARGETS=6 };
void network_tick(const union probe_target targets[PROBE_TARGETS]);
void observe_query(const struct upstream *,bool,const uint8_t *,size_t);
void observe_network(const struct upstream *s,bool private_host);
void network_set_probe_start(unsigned worker,uint64_t started);
void network_pause(const struct configuration *root);
bool profile_timed_out(const struct configuration *root);
/* Only scheduled probes can mark an endpoint down. */
static inline void watchdog_sample(struct upstream_health *h,bool ok,uint64_t now) {
    h->watchdog_until_ms=now+90000;
    h->watchdog_ok=ok;
}
const char *watchdog_state(const struct configuration *c,uint64_t now);
void record_health(struct upstream_health *target,const struct upstream_health *sample);
bool profile_local_server(const struct upstream *);
void dnssec_hint(const char *,const char *,uint64_t,const char *,uint64_t,bool);
struct validation_info {
    struct quic_sample initial;
    uint64_t proof_deadline,client_deadline;
    bool retry,reserve,proof_budget;
    unsigned upstream_ede;
    bool no_authority;
    const char *state;
    char reason[192];
    unsigned first_ms,proof_ms,calls,aux,joined,alias_hits,proof_hits,net_ms,key_ms,elapsed_ms,cpu_us,wait_ms;
};
int validate_exchange(struct configuration *,struct upstream *,const char *,uint64_t,
                      uint8_t *,size_t,uint8_t *,size_t *,uint64_t,struct validation_info *,bool);
extern atomic_uint validation_ticket;
unsigned validation_cost(const char *url,const char *profile,uint64_t revision,uint64_t now);
void validation_stats(struct json_object *);
void validation_close(void);
void validation_fallback(void);
int dnssec_start(struct configuration *);
void dnssec_stop(void);
bool record_probe(struct upstream_health *target,const struct upstream_health *sample);
void log_probe(const struct upstream *server,const char *pool,size_t index);
/* Called with health_lock held. A nonzero slot is one-based. */
bool recent_primary_timeout(const struct upstream_health *health,uint64_t now);
bool recent_reserve_success(const struct upstream_health *health,uint64_t now);
size_t recent_reserve(const struct configuration *root,const struct named_profile *p,uint64_t now);
void count_reserve_first(const struct configuration *root,const struct upstream *reserve);

/* upstream.c */
int group_server_exchange(struct configuration *c,struct upstream *server,uint64_t revision,
                                 uint8_t *query,size_t size,uint8_t *answer,size_t *length,uint64_t deadline,
                                 uint64_t *resume_at,bool service_failed,bool sole_recovery);
bool pool_prefers_fast(const struct configuration *c,unsigned pool);
void select_server(struct configuration *root,unsigned pool,size_t measured,uint64_t now);
int profile_exchange(struct configuration *c,uint8_t *query,size_t size,uint8_t *answer,size_t *length,
                            uint16_t qtype,uint64_t *resume_at);
static inline bool shared_dot(const struct configuration *c,const struct upstream *s) {
    if (c->gateway_mode || s->protocol!=DNS_DOT) return false;
    for (size_t i=0;i<c->fallback_count;i++)
        if (s==&c->fallbacks[i]) return true;
    return false;
}
void network_pool_growth(uint64_t at,uint64_t elapsed_us);
void network_wait_result(bool skipped,const char *status,uint64_t queued,uint64_t deferred,uint64_t started,const struct dns_job *job);
void plan_named(struct configuration *root,const char *id,bool ptr,bool single,bool protect,const struct dns_question *q,struct named_plan *plan);
int named_exchange(struct named_plan *plan,struct configuration *c,uint8_t *query,
                          size_t size,uint8_t *answer,size_t *length,uint64_t *resume_at);
int route_exchange(struct configuration *c, const char *endpoint, uint8_t *query,
                          size_t size, uint8_t *answer, size_t *length, bool public_only,
                          uint64_t deadline,uint64_t *resume_at,bool service_failed,bool sole_recovery);

/* connections.c */
bool ordinary_ready(const char *url,bool short_idle,bool reserve);
struct upstream *take_session(struct upstream *server,bool reserve);
void park_session(struct upstream *server,struct upstream *idle,bool reserve);
bool ai_route_ready(const char *url);
struct upstream *take_route(const char *url,bool ai);
void return_route(struct upstream *s);
void maintain_routes(bool shutdown_pool);
void prepare_spare(struct configuration *config,const struct host_table *hosts,uint8_t *answer);

/* resolver.c */
bool temporary_reply(const uint8_t *answer,size_t length);
time_t cache_now(void);
int resolve(struct configuration *c, struct host_table *hosts,
                   uint8_t *query, size_t size, uint8_t *answer, size_t capacity, size_t *length,
                   uint64_t started,uint64_t queue_ms,uint64_t *resume_at,bool trace,struct dns_flight **waiting);
void decorate_event(struct json_object *event,struct configuration *c);
size_t expire_ai(struct configuration *,struct host_table *,struct dns_job *,uint8_t *);
size_t fast_local(struct configuration *config,struct host_table *hosts,
                         struct dns_job *job,uint8_t *answer);

/* control.c */
int socket_io(int fd,uint8_t *data,size_t length,bool write);
int control_listen(const char *config, char path[108]);
void *control_run(void *opaque);

/* workers.c */
void pool_snapshot(struct worker_pool *,struct json_object *);
uint64_t task_cpu_us(void);
int loop_add(struct dns_worker *w);
void loop_drop(struct dns_worker *w);
void loop_enqueue(struct worker_pool *pool);
void loop_notify(struct worker_pool *pool);
void *loop_run(void *opaque);
int loop_idle(uint64_t ms);
int pool_start(struct worker_pool *,unsigned);
bool enqueue(struct worker_pool *pool,struct dns_job job);
void tcp_remove(struct tcp_inputs *inputs,size_t i,bool handed_off);
void receive_clients(struct worker_pool *pool,struct tcp_inputs *inputs,int udp,int tcp,
                            uint8_t *query,uint8_t *answer);
void *worker_run(void *opaque);


#endif
