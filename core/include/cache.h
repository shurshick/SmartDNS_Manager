/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_CACHE_H
#define SMARTDNS_CACHE_H
#include "core.h"
#include <time.h>
void cache_echo_question(const uint8_t *,size_t,uint8_t *,bool);
bool cache_case_match(const uint8_t *,const uint8_t *,size_t,const uint8_t *,size_t);
struct cache_item {
    uint8_t *wire;
    uint64_t hash;
    time_t created, expires;
    char *upstream;
    const char *origin;
    uint16_t key_size, answer_size; /* Each at most DNS_MAX_PACKET. */
    uint8_t ai_profile;
    bool refresh, normal_stale, optimistic, pending;
    uint8_t hits, credit, lead;
    bool cold, prefetched;
    uint8_t owner_profile; /* Includes HTTPS, negative and DNSSEC entries in route invalidation. */
    uint64_t refresh_id;
    time_t retry_at;
};
_Static_assert(DNS_MAX_PACKET<=UINT16_MAX,"cache packet range");
_Static_assert(DNS_AI_PROFILE_COUNT<=256,"cache profile range");
struct dns_cache {
    struct cache_item *items;
    size_t capacity, cursor, used;
    /* Answer-table wire bytes. The PTR marker tail (16 * 512 bytes) is
     * excluded, as are slot metadata and diagnostic upstream strings. */
    size_t bytes, budget, scan;
    uint64_t serial, fresh, stale, misses, expired, evicted, prefetch, refreshes, updated, failed;
    uint64_t prefetch_ids[2]; /* At most two background jobs, including queued jobs. */
    uint64_t prefetch_saved, prefetch_used, prefetch_unused, prefetch_failed;
    uint64_t eligible, with_ecs, with_padding, recurrent;
    uint64_t skip_policy, skip_flags, skip_edns, skip_answer, skip_ttl, skip_cold;
    unsigned active;
    /* Only the shared cache owns refusal metadata. No answer is retained. */
    struct refusal_cache *refused;
    uint64_t refusal_hits;
};
struct stale_info {
    unsigned ttl, age, hits, lead;
    const char *reason;
};
int cache_lookup(struct dns_cache *,const struct dns_question *,const uint8_t *,size_t,
                 uint8_t *,size_t *,time_t,const char **,const char **,struct stale_info *);
void cache_allow_refresh(struct dns_cache *,const uint8_t *,size_t,unsigned,unsigned);
unsigned cache_refresh_credit(struct dns_cache *,const uint8_t *,size_t,uint64_t);
uint64_t cache_take_refresh(struct dns_cache *,time_t,uint8_t **,size_t *);
bool cache_refresh_current(struct dns_cache *,const uint8_t *,size_t,uint64_t);
void cache_refresh_done(struct dns_cache *,const uint8_t *,size_t,uint64_t,time_t,bool);
int cache_init(struct dns_cache *cache, size_t capacity);
void cache_clear_ai(struct dns_cache *,unsigned);
void cache_clear(struct dns_cache *cache);
void cache_free(struct dns_cache *cache);
void cache_prune(struct dns_cache *cache,time_t now);
void cache_mark_normal(struct dns_cache *,const uint8_t *,size_t);
int cache_stale_normal(struct dns_cache *,const uint8_t *,size_t,uint8_t *,size_t *,time_t);
const char *cache_stale_miss(struct dns_cache *,const uint8_t *,size_t,time_t);
void cache_mark_ai(struct dns_cache *,const uint8_t *,size_t,unsigned);
int cache_stale_ai(struct dns_cache *,const uint8_t *,size_t,unsigned,uint8_t *,size_t *,time_t);
size_t cache_refresh_ai(struct dns_cache *,unsigned,uint8_t [512],time_t);
void cache_forget(struct dns_cache *,const uint8_t *,size_t);
void cache_set_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char *origin,const char *upstream);
void cache_get_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char **origin,const char **upstream);
int cache_get(struct dns_cache *cache, const uint8_t *query, size_t length,
              uint8_t *answer, size_t *answer_length, time_t now);
int cache_store_refresh(struct dns_cache *cache, const uint8_t *query, size_t length,
                const uint8_t *answer, size_t answer_length, time_t now, uint32_t max_ttl, uint64_t id);
int cache_store(struct dns_cache *cache, const uint8_t *query, size_t length,
                const uint8_t *answer, size_t answer_length, time_t now, uint32_t max_ttl);
enum { PTR_KEY_CAP=512 };
size_t cache_ptr_key(const struct dns_question *,const uint8_t *,size_t,uint8_t [PTR_KEY_CAP]);
/* 1 stored, 2 already live (TTL unchanged), 0 ineligible, -1 out of memory. */
int cache_ptr_failure(struct dns_cache *,const uint8_t *,size_t,const uint8_t *,size_t,time_t,uint32_t,const char *);
int cache_client_reply(struct dns_cache *,const struct dns_question *,const uint8_t *,size_t,
                       uint8_t *,size_t *,time_t,const char **,const char **);
#endif
