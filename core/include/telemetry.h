/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_TELEMETRY_H
#define SMARTDNS_TELEMETRY_H
#include "core.h"
#include <json-c/json.h>
#include <stdatomic.h>
#include <time.h>
#include <sys/types.h>

struct process_clock {
    uint64_t at, cpu;
    double percent;
    pid_t pid;
};
struct process_sample {
    uint64_t rss, anonymous, file;
    double percent;
};
struct process_sample sample_process(pid_t pid, struct process_clock *previous);
enum { DNS_JOURNAL_CAPACITY = 1024 };

struct telemetry_bucket {
    time_t minute;
    uint64_t total, local, cache, remote, errors;
    uint32_t servfail, dnssec, timeouts;
};
struct ai_failures {
    uint64_t times[3];
    char name[DNS_MAX_NAME];
    uint16_t type;
};
void ai_note_reply(struct ai_failures **, const struct dns_question *, int, uint64_t);
bool ai_recent_failures(const struct ai_failures *, uint64_t);
struct telemetry {
    struct journal_entry **events;
    size_t capacity;
    struct telemetry_bucket buckets[1440];
    struct error_peak {
        time_t minute;
        uint64_t total, errors, ptr, ai;
        uint64_t independent, coalesced;
        unsigned max_group;
        struct peak_failure {
            char server[96], reason[64];
            uint64_t count;
        } failures[6];
    } peaks[16], current_peak;
    unsigned peak_next;
    uint64_t shared_replies,ready_cache,cache_shared,cache_delayed,cache_expired_replies;
    struct recent_errors *recent_errors;
    uint64_t sequence, total, errors, local, cached, remote;
    uint64_t watchdog_queries,watchdog_errors;
    uint64_t rd0_replies[7], attempt_timeouts, rd0_attempt_timeouts;
    uint64_t ptr_errors, ai_errors, cached_ptr_errors, dnssec_refusals;
    uint64_t ai_attempted, ai_coalesced, ai_paused, ai_queued;
    uint64_t type_a, type_aaaa, type_other;
    uint64_t paths[13],types[18];
    uint64_t client_replies, servfail, dnssec_joined, dnssec_repeats, dnssec_unclassified, dnssec_ede;
    struct validation_server {
        char server[256];
        uint64_t secure, insecure, bogus, expired, missing, transport, deadline, recovered;
    } validators[33]; /* last slot aggregates overflow */
    struct refusal_history *refusals;
    double duration;
    size_t next, used;
    atomic_bool logging;
    time_t started;
    uint64_t started_monotonic_ms;
};
void telemetry_validation(struct telemetry *,const char *,const char *,bool);
void telemetry_timeout(struct telemetry *);
void telemetry_forget_names(struct telemetry *);
void telemetry_init(struct telemetry *t);
bool telemetry_valid_capacity(struct json_object *value);
bool telemetry_resize(struct telemetry *t, size_t capacity);
void telemetry_clear(struct telemetry *t);
/* Copy under the telemetry lock. Caller owns the serialized array. */
struct journal_view {
    size_t count,retained,capacity;
    bool logging;
    struct journal_entry *rows[];
};
struct journal_view *telemetry_pin(const struct telemetry *t,size_t offset,size_t limit);
void telemetry_unpin(struct journal_view *v);
size_t telemetry_export_size(const struct journal_view *v);
/* Leave one of the four HTTP workers free for management requests. */
enum { JOURNAL_DOWNLOADS=3 };
struct journal_stream {
    struct journal_view *view;
    size_t row;
    bool separator_sent;
    char block[8192];
};
size_t telemetry_next_block(struct journal_stream *stream,const char **data);
char *telemetry_export_view(const struct journal_view *v);
char *telemetry_journal_page(const struct journal_view *v,int limit,int offset,const char *search,const char *path);
char *telemetry_journal_export(const struct telemetry *t);
struct json_object *telemetry_event(const uint8_t *query, size_t query_size,
    const uint8_t *answer, size_t size, const char *path, const char *rule,
    const char *source, const char *group, const char *upstream,
    const char *peer, bool diagnostic, double milliseconds);
void telemetry_watchdog(struct telemetry *,struct json_object *,const uint8_t *);
void telemetry_record(struct telemetry *t, struct json_object *event);
void telemetry_count_reply(struct telemetry *t, const struct dns_question *q,
                           const char *path, const uint8_t *query, const uint8_t *answer, size_t size, double milliseconds, bool ai, const char *note, bool shared, bool delayed, bool expired, bool local_refusal,
                           bool coalesced, unsigned group);
void telemetry_counters(const struct telemetry *,struct json_object *);
struct json_object *telemetry_snapshot(struct telemetry *t, int limit, int offset,
                                      const char *search, const char *path);
void json_string(struct json_object *object, const char *key, const char *value);
void json_number(struct json_object *object, const char *key, int64_t value);
void json_timestamp(struct json_object *object, const char *key, time_t value);
#endif
