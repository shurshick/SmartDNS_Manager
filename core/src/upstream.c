/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

static const char *exchange_error(int result,const uint8_t *answer) {
    if (result==UPSTREAM_DNS_ERROR) {
        unsigned code=answer[3]&15;
        return code==1 ? "FORMERR" : code==4 ? "NOTIMP" : code==5 ? "REFUSED" : "SERVFAIL";
    }
    return result ? "DNS exchange failed" : "";
}

static void add_failed_trace(struct json_object *attempt,const struct exchange_trace *trace) {
    json_number(attempt,"timeout_ms",trace->timeout_ms);
    struct json_object *addresses=json_object_new_array();
    for (unsigned i=0;i<trace->count;i++) {
        const struct address_timing *t=&trace->addresses[i];
        struct json_object *row=json_object_new_object();
        json_string(row,"ip",t->ip);
        json_number(row,"started_unix_ms",t->started_unix_ms);
        json_number(row,"local_port",t->local_port);
        json_number(row,"remote_port",t->remote_port);
        json_string(row,"family",strchr(t->ip,':') ? "IPv6" : "IPv4");
        json_number(row,"timeout_ms",t->timeout_ms);
        json_object_object_add(row,"already_open",json_object_new_boolean(t->open));
        json_number(row,"tcp_ms",t->tcp_ms);
        json_number(row,"tls_ms",t->tls_ms);
        json_number(row,"exchange_ms",t->exchange_ms);
        if (t->cancelled) json_object_object_add(row,"cancelled",json_object_new_boolean(true));
        json_object_array_add(addresses,row);
    }
    json_object_object_add(attempt,"address_attempts",addresses);
}

/* Client requests and periodic checks compete for the same recovery slot.
 * The table can be replaced during I/O; never keep an entry pointer across it. */
int group_server_exchange(struct configuration *c,struct upstream *server,uint64_t revision,
                                 uint8_t *query,size_t size,uint8_t *answer,size_t *length,uint64_t deadline,
                                 uint64_t *resume_at,bool service_failed,bool sole_recovery) {
    struct configuration *root=shared_config(c);
    char key[2048];
    upstream_key(server,key);
    pthread_mutex_lock(&health_lock);
    struct group_health *entry=find_group_server(root->group_servers,root->group_server_count,key);
    uint64_t now=dns_now_ms();
    if (now>=deadline || (revision && revision!=root->group_revision)) {
        pthread_mutex_unlock(&health_lock);
        return GROUP_DEFERRED;
    }
    /* A scheduled AI probe gets the full transport budget, even during backoff.
     * Live AI queries never queue behind it or another recovery owner. */
    bool ai=server->public_only;
    bool retry_timeout=sole_recovery && ai && entry && entry->status.timed_out;
    if (entry && entry->retry_after>now &&
        ((!revision && !retry_timeout) || !ai || entry->retry_after==UINT64_MAX)) {
        if (resume_at && !ai && entry->wait_on_timeout) {
            uint64_t ready=entry->retry_after==UINT64_MAX ? now+100 : entry->retry_after;
            *resume_at=ready<deadline ? ready : deadline;
        }
        pthread_mutex_unlock(&health_lock);
        return GROUP_DEFERRED;
    }
    uint64_t instance=entry ? entry->instance : 0;
    bool recovery=entry && entry->retry_after;
    bool service_budget_only=service_failed && entry && !recovery && !entry->status.failed;
    if (recovery) entry->retry_after=UINT64_MAX;
    if (revision && ai) deadline=now+GROUP_CLIENT_TIMEOUT_MS;
    else if (ai && entry && (recovery || entry->status.failed) && deadline>now+AI_RECOVERY_CLIENT_MS)
        deadline=now+AI_RECOVERY_CLIENT_MS;
    pthread_mutex_unlock(&health_lock);

    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    bool warm=server->tls || server->quic;
    uint64_t start=dns_now_ms();
    int result=upstream_exchange(server,&boot,*c->settings->cafile ? c->settings->cafile : NULL,
                                 query,size,answer,length,deadline);
    bool report=false;
    size_t index=0;
    pthread_mutex_lock(&health_lock);
    entry=find_group_server(root->group_servers,root->group_server_count,key);
    bool cancelled=ai && !revision && dns_cancelled();
    bool limited=ai && !revision && result && server->health.timed_out &&
        deadline<start+(warm && !server->health.connect_ms ? AI_WARM_MIN_MS : AI_COLD_MIN_MS);
    bool queued=!revision && c->queue_short && result && server->health.timed_out &&
                !server->health.certificate_error;
    if (!revision) c->queue_timeout=queued;
    if (ai && !revision) c->attempt_short=limited || queued;
    if (entry && entry->instance==instance && (cancelled || limited || queued)) {
        if (recovery) entry->retry_after=dns_now_ms();
    } else if (entry && entry->instance==instance && service_budget_only && result &&
        (server->health.timed_out || dns_now_ms()>=deadline)) {
        /* This profile ran out of its shorter budget. The same endpoint can
         * still serve other groups within their ordinary transport deadline. */
        entry->status.checks++;
        entry->status.failures++;
        entry->status.timeouts++;
        entry->status.last_failure=time(NULL);
    } else if (entry && entry->instance==instance) {
        bool previous_failure=entry->status.failed;
        bool repeated_timeout=entry->status.timed_out && server->health.timed_out;
        record_health(&entry->status,&server->health);
        if (revision) {
            index=(size_t)(entry-root->group_servers);
            report=record_probe(&entry->status,&server->health);
        }
        if (entry->named && (revision || server->health.failed))
            named_sample(root,(size_t)(entry-root->group_servers),revision!=0);
        if (recovery || !entry->retry_after) {
            if (!result || result==UPSTREAM_DNS_ERROR) {
                entry->retry_after=0;
                entry->wait_on_timeout=false;
            }
            else if (recovery) entry->retry_after=dns_now_ms()+2000;
            else if (previous_failure) {
                /* A timeout may already have consumed four seconds. Let one
                 * exchange test recovery now. Keep the pause for explicit failures. */
                entry->wait_on_timeout=repeated_timeout;
                entry->retry_after=dns_now_ms()+(repeated_timeout ? 0 : 2000);
            }
        }
    }
    pthread_mutex_unlock(&health_lock);
    if (report) log_probe(server,"group",index);
    return result;
}

bool pool_prefers_fast(const struct configuration *c,unsigned pool) {
    return pool==2 ? c->gateway_prefer_fast : c->prefer_fast;
}

/* The caller holds health_lock while updating samples and selecting a server. */
void select_server(struct configuration *root,unsigned pool,size_t measured,uint64_t now) {
    if (!pool_prefers_fast(root,pool)) return;
    struct upstream *servers=pool==2 ? root->gateways : pool ? root->fallbacks : root->upstreams;
    size_t count=pool==2 ? root->gateway_count : pool ? root->fallback_count : root->upstream_count;
    upstream_select(&root->choices[pool],servers,count,measured,now);
}

struct profile_request {
    size_t remaining;
    uint16_t qtype;
    unsigned timeouts,connect,verified_ms,reserve_ms;
    bool ready,local_busy,using_reserve,recovered;
    enum profile_dnssec dnssec_mode;
    const char *authority_failure;
    bool reserve_first,rotate,adaptive,ptr,queue_timeout,skipped,security_rejected,quic;
    const char *visited[PROFILE_ENDPOINTS];
    size_t visits;
    size_t preferred; /* one-based slot across primary and reserve */
    /* An unexplained SERVFAIL may be a DNSSEC rejection. Keep the reply
     * across pools until a trusted resolver authenticates an alternative. */
    const char *profile;
    uint64_t revision;
    uint8_t *packet;
    size_t size;
    const char *path, *upstream;
};

static uint64_t profile_budget(const struct profile_request *plan,
                               unsigned latency,uint64_t left) {
    if (!plan->adaptive) return left/plan->remaining;
    size_t count=plan->remaining;
    /* A confirmed winner is the only known live endpoint. Do not divide
     * its first exchange equally among all the failed probes. Keep time
     * for another endpoint if this one fails again. */
    if (plan->recovered && count>1) {
        uint64_t share=left/2;
        uint64_t normal=attempt_budget(plan->ready,latency,left,count,false);
        if (share>ATTEMPT_CAP_MS) share=ATTEMPT_CAP_MS;
        return normal>share ? normal : share;
    }
    /* After repeated timeouts, budget for fewer viable attempts. Fast
     * failures still leave every configured endpoint eligible. */
    bool slow=(plan->timeouts || plan->reserve_first) && !plan->rotate;
    size_t slots=plan->timeouts>=4 ? 1 : 5-plan->timeouts;
    if (slots>4) slots=4;
    if (slow && count>slots) count=slots;
    if (slow && count>1) {
        uint64_t cost=latency+(plan->ready ? 0 : plan->connect);
        if (cost<PROFILE_COLD_FLOOR_MS) cost=PROFILE_COLD_FLOOR_MS;
        /* One unusually slow success must not consume the whole request. */
        if (cost>ATTEMPT_CAP_MS) cost=ATTEMPT_CAP_MS;
        while (count>1 && left<count*cost) count--;
    }
    uint64_t budget=attempt_budget(plan->ready,latency,left,count,false);
    if (!plan->rotate && count>1) {
        uint64_t fair=left/count;
        uint64_t need=latency+(uint64_t)(plan->ready ? 0 : plan->connect);
        /* Leave half a fair slice of headroom at most. A cold proof may
         * still borrow time after the first responsive wire exchange. */
        if (plan->verified_ms) {
            uint64_t verified=plan->verified_ms+plan->verified_ms/4;
            if (need<verified) need=verified;
        }
        if (plan->quic) {
            unsigned window=quic_window(plan->ready,plan->reserve_ms,plan->connect,latency,left,fair);
            if (window>budget) budget=window;
        }
        if (slow && need<fair) need=fair;
        /* Bound the cost of a cold handshake and leave room for failover. */
        if (need>fair+fair/2) need=fair+fair/2;
        if (need>budget) budget=need;
    }
    return plan->rotate && budget>ATTEMPT_CAP_MS ? ATTEMPT_CAP_MS : budget;
}

static uint64_t profile_deadline(struct profile_request *plan,struct configuration *c,
                                 unsigned latency,uint64_t now) {
    uint64_t left=c->request_deadline-now;
    uint64_t budget=profile_budget(plan,latency,left);
    /* Compare the same plan, including recovery caps, with the ready-queue
     * time returned. A full-size attempt is evidence even on a busy router. */
    c->queue_short=c->dominant_queue_ms &&
        budget*2<=profile_budget(plan,latency,left+c->dominant_queue_ms);
    return now+budget;
}
/* Count completed upstream exchanges once, regardless of tracing or final reply. */
static void count_attempt_timeout(struct configuration *c,const struct upstream *server,
                                  int result,const uint8_t *query) {
    if (!c->count_client_attempts || !result || result==UPSTREAM_DNS_ERROR ||
        c->queue_timeout || !server->health.timed_out || server->health.certificate_error) return;
    struct telemetry *t=shared_config(c)->telemetry;
    pthread_mutex_lock(&telemetry_lock);
    telemetry_timeout(t);
    if (!(query[2]&1)) t->rd0_attempt_timeouts++;
    pthread_mutex_unlock(&telemetry_lock);
}

/* Identical DNSSEC and trace handling for the default and named profiles. */
static int profile_attempt(struct profile_request *pending,struct configuration *c,
                           struct upstream *server,const char *url,bool named,
                           uint8_t *query,size_t size,uint8_t *answer,size_t *length,unsigned latency) {
    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    uint8_t flags=query[3];
    bool plain=!named && !c->gateway_mode;
    bool profile_dns=named || strcmp(c->last_path,"gateway");
    enum profile_dnssec mode=named ? pending->dnssec_mode : shared_config(c)->dnssec_mode;
    bool disabled=profile_dns && mode!=PROFILE_VALIDATE;
    bool remote=profile_dns && mode==PROFILE_SERVER && (query[2]&1) && !(flags&0x10);
    bool protect=profile_dns && !disabled && (query[2]&1) && !(flags&0x10);
    pending->skipped=false;
    const char *profile=named ? pending->profile : "";
    bool local=protect && profile_local_server(server);
    protect=protect && !local;
    /* A rejected signed reply permits one cross-check through another
     * validating endpoint. Never fall through to a local exception. */
    if (c->validation_refused && !protect) {
        pending->remaining=0;
        pending->skipped=true;
        return -1;
    }
    struct validation_info info={0};
    /* A responsive resolver may need several round trips for a cold chain.
     * Keep the first exchange on its original budget and leave at least
     * half the remaining client window for failover when borrowing time. */
    uint64_t now=dns_now_ms();
    if (protect && (pending->adaptive || pending->ptr) && !pending->rotate && now<c->request_deadline)
        info.proof_deadline=now+(c->request_deadline-now)/2;
    info.client_deadline=c->request_deadline;
    info.retry=*c->last_upstream!=0;
    info.reserve=pending->using_reserve;
    bool reserve=shared_dot(c,server);
    uint64_t before=dns_now_ms();
    struct upstream *idle=take_session(server,reserve);
    now=dns_now_ms();
    uint64_t wait=reserve ? now-before : 0;
    /* Availability in the scheduler is only a hint. Price the acquired socket. */
    if (server->quic && !quic_idle_ms(server->quic)) upstream_disconnect(server);
    pending->ready=server->tls || server->quic;
    pending->quic=server->protocol==DNS_DOQ || server->protocol==DNS_DOH3;
    unsigned learned=0;
    if (pending->quic && pending->ready && pending->adaptive && pending->remaining>1) {
        unsigned ms=quic_reserve(server->url,pending->qtype,now);
        if (ms>pending->reserve_ms) pending->reserve_ms=learned=ms;
    }
    uint64_t attempt_deadline=now<c->request_deadline ? profile_deadline(pending,c,latency,now) : now;
    pending->recovered=false;
    if (c->validation_refused) pending->remaining=0;
    else pending->remaining--;
    if (attempt_deadline<=now) {
        park_session(server,idle,reserve);
        pending->skipped=true;
        return -1;
    }
    struct exchange_trace trace;
    trace.count=trace.timeout_ms=0;
    server->trace=c->attempts ? &trace : NULL;
    server->reserve_reply=pending->quic && pending->adaptive && pending->remaining>0;
    /* Request the resolver's verdict without forcing DO or changing the client cache key. */
    if (remote) query[3]|=0x20;
    int result=protect ? validate_exchange(c,server,profile,pending->revision,query,size,
                answer,length,attempt_deadline,&info,false) :
                named ? group_server_exchange(c,server,0,query,size,answer,length,attempt_deadline,
                                              NULL,false,false) :
                upstream_exchange(server,&boot,*c->settings->cafile ? c->settings->cafile : NULL,
                                 query,size,answer,length,attempt_deadline);
    if (remote) query[3]=flags;
    if (!result) c->refresh_latency_ms=protect ? info.elapsed_ms : server->health.latency_ms;
    if (!result) c->refresh_safe=!named && ((protect && !strcmp(info.state,"insecure")) ||
        (disabled && (query[2]&1) && !(flags&0x10) && !profile_local_server(server)));
    /* Key lookups may use another stream. Train the A/AAAA estimate on
     * the first DNS reply, never on a subsequent DS or DNSKEY exchange. */
    if (protect && info.calls) server->health.wire=info.initial;
    server->reserve_reply=false;
    server->trace=NULL;
    park_session(server,idle,reserve);
    if (protect && !info.calls && (!strcmp(info.state,"busy") || !strcmp(info.state,"deadline"))) {
        pending->skipped=pending->local_busy=true;
        pending->remaining=0;
        return -1;
    }
    bool server_ad=remote && !result && (answer[3]&0x20) && !(answer[2]&2);
    /* Only clients signalling AD or DO receive the delegated verdict. */
    if ((local || disabled) && (!result || result==UPSTREAM_DNS_ERROR) && (answer[3]&0x20)) {
        struct dns_question question;
        if (!server_ad || (!(flags&0x20) && (dns_question(query,size,&question) ||
                                            !query_do(query,size,question.end))))
            answer[3]&=~0x20;
        if (local) c->ordinary_error=true;
    }
    bool rejected=protect && (!strcmp(info.state,"bogus") || !strcmp(info.state,"expired"));
    if (rejected && c->validation_refused && strcmp(c->last_upstream,url)) c->confirmed_refusal=true;
    c->validation_refused|=rejected;
    if (!protect && result==UPSTREAM_DNS_ERROR && *length>=12) {
        info.upstream_ede=dns_transport_ede(answer,*length);
        info.no_authority=(answer[3]&15)==2 && info.upstream_ede==22;
    }
    if (info.upstream_ede && !c->failure_ede) c->failure_ede=info.upstream_ede;
    /* Stop only after two distinct endpoints explicitly report EDE 22.
     * A timeout, missing proof or one resolver's opinion is not enough. */
    if (result && info.no_authority) {
        if (pending->authority_failure && strcmp(pending->authority_failure,url)) {
            pending->remaining=0;
            c->failure_ede=22;
        } else pending->authority_failure=url;
    }
    /* A local exception cannot settle an ambiguous SERVFAIL or replace
     * an incomplete proof. Keep the original error for a validated retry. */
    bool unverified=(protect && result && strcmp(info.state,"transport")) ||
                    (local && !result && (pending->packet || pending->security_rejected));
    if (protect) {
        c->ordinary_error=true;
        pending->skipped=!info.calls || unverified;
        bool recovered=!result && pending->security_rejected;
        if (recovered) validation_fallback();
        if (c->count_client_attempts && result!=GROUP_DEFERRED) {
            pthread_mutex_lock(&telemetry_lock);
            telemetry_validation(shared_config(c)->telemetry,url,info.state,recovered);
            pthread_mutex_unlock(&telemetry_lock);
        }
    }
    if (plain) {
        if (result==UPSTREAM_DNS_ERROR || server->health.certificate_error ||
            (result && !server->health.timed_out)) c->ordinary_error=true;
    }
    c->queue_timeout=!unverified && result && result!=GROUP_DEFERRED && c->queue_short &&
                     server->health.timed_out && !server->health.certificate_error;
    pending->queue_timeout|=c->queue_timeout;
    if (result && result!=GROUP_DEFERRED && !unverified && !c->queue_timeout &&
        server->health.timed_out && !server->health.certificate_error) pending->timeouts++;
    if (result==GROUP_DEFERRED) return -1;
    if (!unverified) count_attempt_timeout(c,server,result,query);
    if (c->attempts) {
        struct json_object *attempt=json_object_new_object();
        json_string(attempt,"server",url);
        json_string(attempt,"state",result || unverified ? "error" : "success");
        char text[512];
        json_string(attempt,"error",unverified ? "DNSSEC not confirmed" :
                    server->health.tls_error.stage ? tls_failure_text(&server->health.tls_error,text,sizeof(text)) :
                    exchange_error(result,answer));
        json_number(attempt,"milliseconds",protect ? info.elapsed_ms : server->health.latency_ms);
        if (remote) json_string(attempt,"validation",result ? "server_error" :
                                server_ad ? "server_ad" : "server_no_ad");
        if (info.upstream_ede) json_number(attempt,"upstream_ede",info.upstream_ede);
        if (protect) {
            json_string(attempt,"validation",info.state);
            if (info.calls) {
                json_number(attempt,"initial_ms",info.first_ms);
                json_number(attempt,"proof_ms",info.proof_ms);
            }
            if (info.proof_budget) json_string(attempt,"failure","dnssec_deadline");
            if (*info.reason) json_string(attempt,"validation_reason",info.reason);
            if (!result && pending->security_rejected) json_number(attempt,"validation_recovered",1);
            json_number(attempt,"validation_cpu_us",info.cpu_us);
            json_number(attempt,"validation_wait_ms",info.wait_ms+(info.retry ? 0 : c->validator_wait_ms));
            json_number(attempt,"key_ms",info.key_ms);
            json_number(attempt,"key_queries",info.aux);
            json_number(attempt,"key_joined",info.joined);
            if (info.proof_hits) json_number(attempt,"proof_reused",info.proof_hits);
            if (info.alias_hits) json_number(attempt,"cname_reused",info.alias_hits);
            json_number(attempt,"validation_exchanges",info.calls);
            json_number(attempt,"validation_net_ms",info.net_ms);
        }
        if (plain && !unverified && !pending->skipped) {
            json_number(attempt,"socket_wait_ms",wait);
            const struct quic_sample *wire=&server->health.wire;
            if (pending->quic && wire->measured) {
                json_string(attempt,"quic_family",wire->ipv6 ? "IPv6" : "IPv4");
                json_number(attempt,"quic_reply_ms",wire->reply_ms);
                json_number(attempt,"quic_rtt_ms",wire->rtt_ms);
                json_number(attempt,"quic_lost",wire->lost);
                json_number(attempt,"quic_budget_ms",attempt_deadline-now);
                if (learned) json_number(attempt,"quic_late_budget_ms",learned);
                if (quic_diagnostics()) json_number(attempt,"quic_retransmits",wire->retransmits);
            }
            json_number(attempt,"connect_ms",server->health.connect_ms);
            json_number(attempt,"exchange_ms",server->health.exchange_ms);
            json_object_object_add(attempt,"reused",json_object_new_boolean(server->health.reused));
            if (server->health.certificate_error) json_string(attempt,"failure","certificate");
            else if (server->health.timed_out) json_string(attempt,"failure","timeout");
            else if (result && result!=UPSTREAM_DNS_ERROR) json_string(attempt,"failure","transport");
        }
        if (c->queue_timeout) json_string(attempt,"failure","queue_timeout");
        if (result || unverified) add_failed_trace(attempt,&trace);
        json_object_array_add(c->attempts,attempt);
    }
    c->last_upstream=url;
    if (unverified) {
        pending->security_rejected=true;
        c->ordinary_error=true;
        return -1;
    }
    /* RD=0 asks for a non-recursive answer. Keep an explicit refusal or
     * failure from the responding resolver, including its DNSSEC/EDE data. */
    if (plain && result==UPSTREAM_DNS_ERROR && !(query[2]&1) &&
        ((answer[3]&15)==5 || (answer[3]&15)==2)) return 0;
    if (result==UPSTREAM_DNS_ERROR && (dns_u16(answer+2)&15)==2 && !(flags&0x10)) {
        enum dns_failure_kind kind=dns_classify_servfail(answer,*length);
        if (kind==DNS_FAILURE_STOP) return 0;
        if (kind==DNS_FAILURE_OPAQUE && !pending->packet) {
            pending->packet=malloc(*length);
            if (!pending->packet) return 0;
            memcpy(pending->packet,answer,*length);
            pending->size=*length;
            pending->path=c->last_path;
            pending->upstream=c->last_upstream;
        }
    }
    return result;
}
static int profile_finish(struct profile_request *pending,struct configuration *c,
                          uint8_t *answer,size_t *length,int result,uint64_t *resume_at) {
    if (pending->local_busy && !*c->last_upstream && resume_at) {
        uint64_t now=dns_now_ms();
        if (now<c->request_deadline) {
            uint64_t next=now+100;
            *resume_at=next<c->request_deadline ? next : c->request_deadline;
            c->validator_deferred=true;
            return GROUP_DEFERRED;
        }
    }
    if (pending->packet) {
        if (result && !c->validation_refused) {
            memcpy(answer,pending->packet,pending->size);
            *length=pending->size;
            c->last_path=pending->path;
            c->last_upstream=pending->upstream;
            result=0;
        }
        free(pending->packet);
    }
    if (!result) c->validation_refused=false;
    if (result && pending->security_rejected && result!=UPSTREAM_DNS_ERROR) c->ordinary_error=true;
    return result;
}
static bool session_ready(const struct configuration *c,const struct upstream *s) {
    return ordinary_ready(s->url,s->short_idle,shared_dot(c,s));
}
static struct reply_window estimate(const struct upstream_health *h,unsigned type,uint64_t now) {
    struct reply_window w={0};
    if (type==1 || type==28 || type==65) w=h->replies[type==65 ? 2 : type==28];
    if (!w.mean) w.mean=h->reply_ms;
    if (now/1000>=w.until) w.reserve=0;
    return w;
}
/* Use history only to break ties between eligible peers on a security
 * retry. Never promote another profile, an unavailable or a local server. */
static unsigned proof_rank(struct configuration *c,const char *url) {
    const struct telemetry *t=shared_config(c)->telemetry;
    if (!t) return 0;
    unsigned score=0;
    pthread_mutex_lock(&telemetry_lock);
    for (size_t i=0;i<32 && *t->validators[i].server;i++) {
        const struct validation_server *v=t->validators+i;
        if (strcmp(url,v->server)) continue;
        if (v->secure) score=1+(unsigned)(100*v->secure/(v->secure+v->missing+v->bogus+v->expired));
        break;
    }
    pthread_mutex_unlock(&telemetry_lock);
    return score;
}
static int group_exchange(struct profile_request *pending, struct configuration *c,
                          struct upstream *servers, size_t count, size_t only, size_t leave,uint64_t eligible,
                          uint8_t *query, size_t size, uint8_t *answer, size_t *length) {
    uint64_t deadline=c->request_deadline;
    size_t order[64];
    struct configuration *shared=shared_config(c);
    unsigned pool=servers==c->upstreams ? 0 : servers==c->fallbacks ? 1 : 2;
    struct upstream *health=pool==0 ? shared->upstreams : pool==1 ? shared->fallbacks : shared->gateways;
    unsigned type=pending->qtype;
    uint64_t observed=dns_now_ms();
    pthread_mutex_lock(&health_lock);
    struct reply_window window[64];
    unsigned connect[64];

    for (size_t i=0;i<count;i++) {
        servers[i].health.failed=health[i].health.failed;
        window[i]=estimate(&health[i].health,type,observed);
        connect[i]=health[i].health.setup_ms;
    }
    size_t preferred=0;
    if (pool_prefers_fast(shared,pool)) preferred=shared->choices[pool].index;
    size_t offset=pool==1 ? c->upstream_count : 0;
    if (pending->preferred>offset && pending->preferred<=offset+count)
        preferred=pending->preferred-offset-1;
    pthread_mutex_unlock(&health_lock);
    for (size_t i=0;i<count;i++) order[i]=i;
    if (preferred<count && preferred) {
        memmove(order+1,order,preferred*sizeof(*order));
        order[0]=preferred;
    }
    for (size_t i=1;i<count;i++) {
        size_t k=i;
        while (k && servers[order[k-1]].health.failed && !servers[order[k]].health.failed) {
            size_t prior=order[k-1]; order[k-1]=order[k]; order[k]=prior; k--;
        }
    }
    if (only<count) {
        order[0]=only;
        count=1;
    }
    int result=-1;
    for (size_t position=0;position<count && pending->remaining>leave;position++) {
        uint64_t now=dns_now_ms();
        if (now>=deadline) break;
        if (pending->adaptive && pending->timeouts && leave && (pending->timeouts>=3 || deadline-now<2*PROFILE_COLD_FLOOR_MS)) break;
        if (pool==1 && pending->adaptive && only==SIZE_MAX && (pending->timeouts || pending->reserve_first)) {
            for (size_t k=position;k<count;k++) {
                struct upstream *candidate=&servers[order[k]];
                if (candidate->health.failed || !(eligible & (UINT64_C(1)<<order[k]))) continue;
                if (session_ready(c,candidate)) {
                    size_t chosen=order[k];
                    memmove(order+position+1,order+position,(k-position)*sizeof(*order));
                    order[position]=chosen;
                    break;
                }
            }
        }
        if (pending->security_rejected && only==SIZE_MAX) {
            unsigned best=0;
            size_t pick=position;
            for (size_t k=position;k<count;k++) {
                size_t idx=order[k];
                if (servers[idx].health.failed || !(eligible & (UINT64_C(1)<<idx))) continue;
                unsigned score=proof_rank(c,servers[idx].url);
                if (score>best) { best=score; pick=k; }
            }
            size_t tmp=order[pick]; order[pick]=order[position]; order[position]=tmp;
        }
        size_t i=order[position];
        pending->using_reserve=pool==1;
        pending->verified_ms=pool!=2 && pending->adaptive && (query[2]&1) && !(query[3]&0x10) ?
            validation_cost(servers[i].url,"",pending->revision,now) : 0;
        pending->connect=connect[i];
        if (!(eligible & (UINT64_C(1)<<i))) continue;
        if (pending->adaptive) {
            size_t j=0;
            while (j<pending->visits && strcmp(pending->visited[j],servers[i].url)) j++;
            if (j<pending->visits) { pending->remaining--; continue; }
            pending->visited[pending->visits++]=servers[i].url;
        }
        /* Recompute after each attempt so a quick refusal leaves more time
         * for the next endpoint. Never restart the clock on pool changes. */
        pending->recovered=pending->recovered && pending->preferred==offset+i+1;
        pending->reserve_ms=window[i].reserve;
        result=profile_attempt(pending,c,&servers[i],servers[i].url,false,
                               query,size,answer,length,window[i].mean);
        if (shared!=c && !c->queue_timeout && !pending->skipped) {
            pthread_mutex_lock(&health_lock);
            record_health(&health[i].health,&servers[i].health);
            if (!result || (pending->security_rejected && !servers[i].health.failed))
                watchdog_sample(&health[i].health,true,dns_now_ms());
            if (!c->validation_refused || !result) observe_query(&servers[i],pool==2,query,size);
            if (pool==1 && pending->reserve_first) {
                count_reserve_first(shared,&servers[i]);
                pending->reserve_first=false;
            }
            if (servers[i].health.failed) select_server(shared,pool,SIZE_MAX,dns_now_ms());
            pthread_mutex_unlock(&health_lock);
        }
        if (!result) break;
    }
    return result;
}

/* A failed exchange for one name isn't enough to pause a profile while it
 * still has untried or working endpoints. A valid negative DNS reply counts
 * as a working transport. Group routes, HOSTS and cache use separate paths. */
/* Under health_lock. Do not use stale data on TLS or validation errors. */
bool profile_timed_out(const struct configuration *root) {
    for (size_t i=0;i<root->upstream_count+root->fallback_count;i++) {
        const struct upstream_health *h=i<root->upstream_count ? &root->upstreams[i].health :
            &root->fallbacks[i-root->upstream_count].health;
        if (!h->timed_out || h->certificate_error) return false;
    }
    return root->upstream_count!=0;
}

/* Among recently responsive routes prefer the lowest measured latency.
 * Equal observations keep configured order. Caller holds health_lock. */
static bool better_recent(const struct upstream_health *h,const struct upstream_health *best,uint64_t now,bool protect) {
    if (!recent_reserve_success(h,now)) return false;
    if (!best) return true;
    (void)protect;
    return h->success_ms<best->success_ms;
}

int profile_exchange(struct configuration *c,uint8_t *query,size_t size,uint8_t *answer,size_t *length,
                            uint16_t qtype,uint64_t *resume_at) {
    struct configuration *root=shared_config(c);
    bool ptr=qtype==12;
    bool ordinary=!c->gateway_mode || c->gateway_fallback;
    struct {
        struct upstream *local, *shared;
        size_t count;
        const char *path;
    } pools[]={
        {c->gateways,root->gateways,c->gateway_mode ? c->gateway_count : 0,"gateway"},
        {c->upstreams,root->upstreams,ordinary ? c->upstream_count : 0,c->gateway_mode ? "gateway_fallback" : "upstream"},
        {c->fallbacks,root->fallbacks,ordinary ? c->fallback_count : 0,c->gateway_mode ? "gateway_fallback" : "fallback"}
    };
    for (size_t i=0;i<3;i++)
        if (pools[i].count && (!pools[i].local || !pools[i].shared)) return -1;
    size_t slot=0;
    pthread_mutex_lock(&health_lock);
    bool dynamic=!ptr && !c->gateway_mode;
    size_t available=pools[0].count+pools[1].count+pools[2].count;
    struct recovery *search=&root->search;
    if ((search->down || search->waiting) && !c->gateway_mode) {
        if (ptr) { pthread_mutex_unlock(&health_lock); return -1; }
        if (!search->token && dns_now_ms()>=search->due) recovery_start(root,NULL,dns_now_ms());
        c->ordinary_wait=true;
        c->ordinary_stale=resume_at && profile_timed_out(root);
        int rc=recovery_wait(search->token!=0,c->request_deadline,resume_at);
        pthread_mutex_unlock(&health_lock);
        return rc;
    }
    size_t winner=dynamic && search->prefer_until>dns_now_ms() ? search->winner+1 : 0;
    bool recovering=root->retry_after!=0;
    size_t order[]={0,1,2};
    size_t reserve=(!winner && !recovering) ? recent_reserve(root,NULL,dns_now_ms()) : 0;
    if (reserve) winner=root->upstream_count+reserve;
    if (winner) {
        order[1]=winner<=root->upstream_count ? 1 : 2;
        order[2]=3-order[1];
    }
    bool single=short_queued_ptr(c,ptr);
    size_t single_index=SIZE_MAX;
    if (single && !recovering) {
        const struct upstream_health *best=NULL;
        uint64_t now=dns_now_ms();
        size_t chosen=0;
        for (size_t pos=0;pos<3;pos++) {
            size_t i=order[pos];
            /* A Gateway request must still go to the configured Gateway first. */
            if (i && pools[0].count) break;
            for (size_t j=0;j<pools[i].count;j++) {
                const struct upstream_health *h=&pools[i].shared[j].health;
                if (better_recent(h,best,now,i && (query[2]&1) && !(query[3]&0x10))) { best=h; chosen=i; single_index=j; }
            }
        }
        if (best) {
            for (size_t pos=0;pos<3;pos++)
                if (order[pos]==chosen) { order[pos]=order[0]; break; }
            order[0]=chosen;
        }
    }
    if (recovering) {
        uint64_t now=dns_now_ms();
        /* A lone server has no second recovery attempt to wait for. */
        uint64_t until=c->request_deadline-(NORMAL_CLIENT_MS-REPLY_MARGIN_MS-850);
        if (root->recovery_inflight || now<root->retry_after ||
            (!ptr && !c->gateway_mode && resume_at && now>=until)) {
            /* Only a profile-wide timeout can serve an expired address
             * without making a new attempt. Never hide certificate failures. */
            c->ordinary_stale=!ptr && !c->gateway_mode && resume_at && profile_timed_out(root);
            pthread_mutex_unlock(&health_lock);
            if (!ptr && !c->gateway_mode && resume_at) {
                c->ordinary_wait=true;
                /* Bound followers only. The recovery owner keeps its exchange budget. */
                if (now<until) {
                    *resume_at=now+75<until ? now+75 : until;
                    return GROUP_DEFERRED;
                }
            }
            return -1;
        }
        root->recovery_inflight=true;
        size_t total=pools[0].count+pools[1].count+pools[2].count;
        if (!total) {
            root->recovery_inflight=false;
            pthread_mutex_unlock(&health_lock);
            return -1;
        }
        slot=root->recovery_cursor%total;
        root->recovery_cursor=(slot+1)%total;
    }
    size_t cursor=slot;
    pthread_mutex_unlock(&health_lock);

    int result=-1;
    bool rotate=recovering && dynamic;
    size_t limit=(recovering || single) ? 1 : ptr ? PTR_ATTEMPTS : dynamic ? available : GATEWAY_ATTEMPTS;
    struct profile_request pending={.qtype=qtype,.remaining=available<limit ? available : limit,.reserve_first=reserve!=0,
                                    .rotate=rotate,.adaptive=dynamic,.ptr=ptr,.preferred=winner,.recovered=winner && !reserve && !recovering};
    /* One recovery owner may try the next endpoints on transport
     * failure. Preserve rotation even for profiles larger than the budget. */
    while (rotate && pending.remaining && dns_now_ms()<c->request_deadline) {
        size_t i=slot<pools[1].count ? 1 : 2;
        size_t index=i==1 ? slot : slot-pools[1].count;
        c->last_path=pools[i].path;
        result=group_exchange(&pending,c,pools[i].local,pools[i].count,index,0,UINT64_MAX,query,size,answer,length);
        slot=(slot+1)%available;
        if (!result || result==UPSTREAM_DNS_ERROR) break;
    }
    for (size_t step=0;!rotate && step<3u;step++) {
        size_t position=step%3,i=order[position];
        uint64_t eligible=UINT64_MAX;
        size_t count=pools[i].count;
        if (count<64) eligible&=(UINT64_C(1)<<count)-1;
        if (!eligible) continue;
        if (recovering && slot>=pools[i].count) {
            slot-=pools[i].count;
            continue;
        }
        if (!pools[i].count) continue;
        if (!pending.remaining || dns_now_ms()>=c->request_deadline) break;
        /* Even a long primary list must leave a chance for the reserve.
         * Gateway and PTR keep their single recovery attempt. */
        size_t leave=0;
        if (!recovering && !single)
            for (size_t j=position+1;j<3;j++)
                if (pools[order[j]].count) leave++;
        c->last_path=pools[i].path;
        result=group_exchange(&pending,c,pools[i].local,pools[i].count,recovering ? slot : single_index,
                              leave,eligible,query,size,answer,length);
        if (!result || recovering) break;
    }
    result=profile_finish(&pending,c,answer,length,result,resume_at);
    c->ordinary_stale=!ptr && !c->gateway_mode && !c->ordinary_error && *c->last_upstream;
    pthread_mutex_lock(&health_lock);
    if (recovering) root->recovery_inflight=false;
    if (pending.local_busy) {
        if (recovering) root->recovery_cursor=cursor;
        pthread_mutex_unlock(&health_lock);
        return result;
    }
    if (rotate && root->retry_after) root->recovery_cursor=slot;
    if (!result || result==UPSTREAM_DNS_ERROR) {
        if (dynamic && (search->down || search->token) && !result) recovery_clear(search);
        root->retry_after=0;
        root->recovery_cursor=0;
        root->previous_profile_failure=false;
    } else if (!pending.security_rejected && !pending.queue_timeout && !(c->dominant_queue_ms && !*c->last_upstream) &&
               (recovering || !root->retry_after)) {
        bool all_failed=true;
        for (size_t i=0;i<3;i++)
            for (size_t j=0;j<pools[i].count;j++)
                if (!pools[i].shared[j].health.failed) all_failed=false;
        /* A malformed response can be specific to the question, even with
         * only one configured endpoint. Allow the next query to confirm. */
        bool exhausted=dynamic && pending.remaining && dns_now_ms()>=c->request_deadline;
        if ((all_failed && root->previous_profile_failure) || exhausted) {
            if (!c->gateway_mode && available>1) {
                if (!search->down && !search->token) {
                    recovery_start(root,NULL,dns_now_ms()+250);
                    search->waiting=all_failed;
                }
            } else {
                root->retry_after=dns_now_ms()+(c->gateway_mode ? 2000 : rotate ? 750 : 250);
                if (!c->gateway_mode) network_pause(root);
            }
        }
        root->previous_profile_failure=all_failed;
    }
    pthread_mutex_unlock(&health_lock);
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}
void plan_named(struct configuration *root,const char *id,bool ptr,bool single,bool protect,const struct dns_question *q,struct named_plan *plan) {
    size_t limit=single ? 1 : ptr ? PTR_ATTEMPTS : PROFILE_ENDPOINTS;
    plan->ptr=ptr;
    pthread_mutex_lock(&health_lock);
    struct named_profile *p=named_find(root->profiles,id);
    if (!p) goto done;
    strcpy(plan->id,p->id);
    plan->dnssec_mode=p->dnssec_mode;
    plan->revision=root->group_revision;
    plan->qtype=q ? q->type : 0;
    uint64_t now=dns_now_ms();
    if (p->search.down || p->search.waiting) {
        if (!ptr && !p->search.token && now>=p->search.due) recovery_start(root,p,now);
        plan->waiting=!ptr;
        plan->finished=!p->search.token;
        goto done;
    }
    size_t winner=!ptr && now<p->search.prefer_until ? p->search.winner+1 : 0;
    size_t confirmed=winner;
    /* Match ordinary DNS: skip a round of timeouts when the reserve has
     * recently answered, but still try the primary if the reserve fails. */
    bool reserve_first=false;
    if (!winner) {
        size_t reserve=recent_reserve(root,p,now);
        if (reserve) winner=p->pool[0].count+reserve;
    }
    if (single) {
        const struct upstream_health *best=NULL;
        for (unsigned j=0;j<2;j++) {
            struct named_pool *pool=&p->pool[j];
            for (size_t k=0;k<pool->count;k++) {
                struct group_health *e=&root->group_servers[pool->index[k]];
                if (e->retry_after<=now && better_recent(&e->status,best,now,protect)) {
                    best=&e->status;
                    winner=1+k+(j ? p->pool[0].count : 0);
                }
            }
        }
    }
    if (winner) reserve_first=winner>p->pool[0].count;
    plan->reserve_first=reserve_first;
    for (unsigned step=0;step<2u;step++) {
        if (step) plan->split=plan->count;
        unsigned j=step%2;
        struct named_pool *pool=&p->pool[reserve_first ? 1-j : j];
        size_t preferred=pool->choice.index;
        if (winner && !j) preferred=winner-1-(reserve_first ? p->pool[0].count : 0);
        size_t max=limit;
        if (!single && !j) {
            struct named_pool *other=&p->pool[reserve_first ? 0 : 1];
            for (size_t k=0;k<other->count;k++) {
                struct group_health *e=&root->group_servers[other->index[k]];
                if (e->retry_after<=now) {
                    max--;
                    break;
                }
            }
        }
        for (unsigned failed=0;failed<2;failed++) {
            for (size_t k=0;k<pool->count && plan->count<max;k++) {
                size_t i=!k ? preferred : k<=preferred ? k-1 : k;
                struct group_health *entry=&root->group_servers[pool->index[i]];
                if (entry->retry_after>now || entry->status.failed!=failed) continue;
                size_t prior=0;
                while (prior<plan->count && strcmp(plan->url[prior],entry->url)) prior++;
                if (prior!=plan->count) continue;
                plan->failed[plan->count]=failed;
                plan->window[plan->count]=estimate(&entry->status,q ? q->type : 0,now);
                plan->connect[plan->count]=entry->status.setup_ms;
                char *url=strdup(entry->url);
                if (!url) goto done;
                if (!plan->count && confirmed && !failed) {
                    size_t slot=i+1+(pool==&p->pool[1] ? p->pool[0].count : 0);
                    plan->recovered=slot==confirmed;
                }
                plan->url[plan->count++]=url;
            }
        }
    }
done:
    pthread_mutex_unlock(&health_lock);
}

/* Use the regular idle policy when this endpoint is also in the default pool. */
static struct upstream *worker_connection(struct configuration *c,const char *url) {
    if (!c->gateway_mode || c->gateway_fallback) {
        for (size_t i=0;i<c->upstream_count;i++)
            if (!strcmp(c->upstreams[i].url,url)) return &c->upstreams[i];
        for (size_t i=0;i<c->fallback_count;i++)
            if (!strcmp(c->fallbacks[i].url,url)) return &c->fallbacks[i];
    }
    return NULL;
}
int named_exchange(struct named_plan *plan,struct configuration *c,uint8_t *query,
                          size_t size,uint8_t *answer,size_t *length,uint64_t *resume_at) {
    if (plan->waiting) return recovery_wait(!plan->finished,c->request_deadline,resume_at);
    struct profile_request pending={.qtype=plan->qtype,.dnssec_mode=plan->dnssec_mode,.reserve_first=plan->reserve_first,.profile=plan->id,.revision=plan->revision,.remaining=plan->count,.adaptive=!plan->ptr,.ptr=plan->ptr,
                                    .security_rejected=plan->security_rejected};
    if (plan->security_rejected) c->ordinary_error=true;
    int result=-1;
    for (size_t i=0;i<plan->count && pending.remaining;i++) {
        uint64_t now=dns_now_ms();
        if (now>=c->request_deadline) break;
        bool reserve=plan->reserve_first ? i<plan->split : i>=plan->split;
        if (pending.adaptive && pending.timeouts && !reserve && !plan->reserve_first &&
            plan->split<plan->count && (pending.timeouts>=3 || c->request_deadline-now<2*PROFILE_COLD_FLOOR_MS)) {
            pending.remaining--;
            continue;
        }
        /* Preserve the confirmed endpoint even if a different reserve has
         * a cached connection. Only this first attempt gets recovery time. */
        pending.recovered=!i && plan->recovered;
        if (!pending.recovered && reserve && pending.adaptive && (pending.timeouts || plan->reserve_first)) {
            size_t end=plan->reserve_first ? plan->split : plan->count;
            for (size_t k=i;k<end;k++) {
                if (plan->failed[k]!=plan->failed[i]) break;
                struct upstream *own=worker_connection(c,plan->url[k]);
                if (!(own ? session_ready(c,own) : ordinary_ready(plan->url[k],true,false))) continue;
                char *url=plan->url[i]; plan->url[i]=plan->url[k]; plan->url[k]=url;
                struct reply_window w=plan->window[i]; plan->window[i]=plan->window[k]; plan->window[k]=w;
                unsigned ms=plan->connect[i]; plan->connect[i]=plan->connect[k]; plan->connect[k]=ms;
                break;
            }
        }
        if (pending.security_rejected && !plan->failed[i]) {
            size_t end=i<plan->split ? plan->split : plan->count, pick=i;
            unsigned best=0;
            for (size_t k=i;k<end && !plan->failed[k];k++) {
                unsigned score=proof_rank(c,plan->url[k]);
                if (score>best) { best=score; pick=k; }
            }
            char *url=plan->url[i]; plan->url[i]=plan->url[pick]; plan->url[pick]=url;
            struct reply_window w=plan->window[i]; plan->window[i]=plan->window[pick]; plan->window[pick]=w;
            unsigned ms=plan->connect[i]; plan->connect[i]=plan->connect[pick]; plan->connect[pick]=ms;
        }
        struct upstream group;
        struct upstream *server=worker_connection(c,plan->url[i]);
        if (!server) {
            if (group_upstream_init(&group,plan->url[i])) { pending.remaining--; continue; }
            group.short_idle=true;
            server=&group;
        }
        pending.using_reserve=reserve;
        pending.verified_ms=pending.adaptive && (query[2]&1) && !(query[3]&0x10) ?
            validation_cost(server->url,plan->id,plan->revision,now) : 0;
        pending.connect=plan->connect[i];
        pending.reserve_ms=plan->window[i].reserve;
        result=profile_attempt(&pending,c,server,plan->url[i],true,query,size,answer,length,plan->window[i].mean);
        if (server==&group) upstream_free(server);
        if (!result) break;
    }
    result=profile_finish(&pending,c,answer,length,result,resume_at);
    snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",c->last_upstream);
    c->last_upstream=c->upstream_copy;
    if (!pending.local_busy && !plan->ptr && *plan->id && !pending.security_rejected && !(result && (pending.queue_timeout ||
        (c->dominant_queue_ms && !*c->last_upstream && dns_now_ms()>=c->request_deadline)))) {
        struct configuration *root=shared_config(c);
        pthread_mutex_lock(&health_lock);
        struct named_profile *p=named_find(root->profiles,plan->id);
        if (p && root->group_revision==plan->revision) {
            if (!result && (p->search.token || p->search.down)) recovery_clear(&p->search);
            bool failed=result && result!=UPSTREAM_DNS_ERROR;
            bool all_failed=failed;
            for (unsigned j=0;j<2 && all_failed;j++)
                for (size_t i=0;i<p->pool[j].count;i++)
                    if (!root->group_servers[p->pool[j].index[i]].status.failed) all_failed=false;
            if (!p->search.down && !p->search.token &&
                ((all_failed && (p->search.previous || !plan->count)) ||
                 (failed && pending.remaining && dns_now_ms()>=c->request_deadline))) {
                recovery_start(root,p,dns_now_ms()+250);
                p->search.waiting=all_failed;
            }
            p->search.previous=all_failed;
        }
        pthread_mutex_unlock(&health_lock);
    }
    for (size_t i=0;i<plan->count;i++) free(plan->url[i]);
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}

int route_exchange(struct configuration *c, const char *endpoint, uint8_t *query,
                          size_t size, uint8_t *answer, size_t *length, bool public_only,
                          uint64_t deadline,uint64_t *resume_at,bool service_failed,bool sole_recovery) {
    c->attempt_short=false;
    c->attempt_timeout=false;
    c->queue_timeout=false;
    if (!public_only) c->queue_short=c->dominant_queue_ms!=0;
    struct upstream *server = take_route(endpoint,public_only);
    c->last_upstream="";
    if (!server) {
        server = malloc(sizeof(*server));
        if (!server) return -1;
        if (group_upstream_init(server, endpoint)) {
            free(server);
            return -1;
        }
        server->short_idle = true;
        server->public_only = public_only;
    }
    snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",server->url);
    c->last_upstream=c->upstream_copy;
    struct exchange_trace trace;
    trace.count=trace.timeout_ms=0;
    server->trace=c->attempts ? &trace : NULL;
    int result = group_server_exchange(c,server,0,query,size,answer,length,deadline,resume_at,service_failed,sole_recovery);
    server->trace=NULL;
    if (result==GROUP_DEFERRED) {
        return_route(server);
        return result;
    }
    /* Manual routes have no delegated DNSSEC policy. Do not copy an
     * unauthenticated AD assertion from a plain resolver to clients. */
    if ((!result || result==UPSTREAM_DNS_ERROR) && (server->protocol==DNS_UDP || server->protocol==DNS_TCP))
        answer[3]&=~0x20;
    count_attempt_timeout(c,server,result,query);
    if (c->attempts) {
        struct json_object *attempt = json_object_new_object();
        json_string(attempt, "server", server->url);
        json_string(attempt, "state", result ? "error" : "success");
        char text[512];
        json_string(attempt,"error",server->health.tls_error.stage ?
                    tls_failure_text(&server->health.tls_error,text,sizeof(text)) : exchange_error(result,answer));
        json_number(attempt, "milliseconds", server->health.latency_ms);
        json_number(attempt,"connect_ms",server->health.connect_ms);
        json_number(attempt,"exchange_ms",server->health.exchange_ms);
        json_object_object_add(attempt,"reused",json_object_new_boolean(server->health.reused));
        if (public_only && result) {
            if (c->attempt_short) json_object_object_add(attempt,"budget_limited",json_object_new_boolean(1));
            json_string(attempt,"failure",server->health.certificate_error ? "certificate" :
                        result==UPSTREAM_DNS_ERROR ? "dns" :
                        server->health.timed_out ? "timeout" : "transport");
        }
        if (c->queue_timeout) json_string(attempt,"failure","queue_timeout");
        if (result) add_failed_trace(attempt,&trace);
        json_object_array_add(c->attempts, attempt);
    }
    if (public_only) {
        c->ai_attempted=true;
        c->attempt_timeout=server->health.timed_out;
        if (!result && server->tls && server->ai_tls_uses<2) server->ai_tls_uses++;
        if (!server->health.reused) server->short_idle=ai_short_idle(server);
    }
    return_route(server);
    /* Return the assigned resolver's DNS reply to the client and AI monitor. */
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}
