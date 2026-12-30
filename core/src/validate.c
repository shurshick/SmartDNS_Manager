/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"
#include <unbound.h>

/* Each cache belongs to one profile revision and one upstream. Never copy
 * an answer, a bogus verdict or an insecure cut to the next fallback. */
enum { SLOTS=sizeof(void*)==4 ? 3 : 4,
       MAX_SEND=16, INFLIGHT=16 };
struct slot {
    struct ub_ctx *ctx;
    char url[2048],profile[49];
    uint64_t revision,epoch,used,last_success,prior_success;
    unsigned users,verified_ms;
    bool reserve;
    struct slot *next;
};
struct job {
    struct slot *slot;
    struct configuration *c;
    struct upstream *server;
    struct validation_info *info;
    struct dns_question question;
    uint64_t deadline;
    int verdict,transport;
    bool want_do,warm,failed,cold,incomplete,retire_context,truncated_proof;
    uint8_t *wire,*chain;
    size_t chain_len;
    uint64_t chain_at;
};
static _Thread_local void *standalone_job;
static struct job *current_job(void) {
    return dns_current ? dns_current->validation : standalone_job;
}
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wake=PTHREAD_COND_INITIALIZER;
static struct slot slots[SLOTS],*overflow;
atomic_uint validation_ticket;
static uint64_t epoch;
static bool warming; /* One background thread, separate from the client quota. */
static struct {
    uint64_t secure,insecure,bogus,missing,expired,transport,deadline,hits,joined,keys,cpu_us,key_ms;
    uint64_t fallback,warm,busy,truncated_proofs;
    unsigned active,peak;
    uint64_t transient,evictions;
} stats;

static struct ub_ctx *make_context(void) {
    struct ub_ctx *ctx=ub_ctx_create();
    /* The address is an iterator routing hint only. The patched library
     * has no outbound DNS path except sdm_dnssec_exchange. */
    if (!ctx || ub_ctx_set_fwd(ctx,"192.0.2.1")) goto fail;
    const char *opts[][2]={
        {"num-queries-per-thread:","8"},{"outgoing-range:","4"},{"outgoing-num-tcp:","1"},
        {"infra-cache-numhosts:","8"},{"msg-cache-size:","16k"},{"rrset-cache-size:","64k"},
        {"key-cache-size:","48k"},{"neg-cache-size:","16k"},{"msg-cache-slabs:","1"},
        {"rrset-cache-slabs:","1"},{"key-cache-slabs:","1"},{"infra-cache-slabs:","1"},
        {"qname-minimisation:","no"},{"harden-dnssec-stripped:","yes"},
        {"val-permissive-mode:","no"},{"val-max-restart:","0"},{"max-sent-count:","16"},
        {"cache-max-ttl:","3600"},{"val-log-level:","2"},{"trust-anchor-signaling:","no"},
        {"val-sig-skew-min:","0"},{"val-sig-skew-max:","0"},{"val-bogus-ttl:","1"}
    };
    for (size_t i=0;i<sizeof(opts)/sizeof(*opts);i++)
        if (ub_ctx_set_option(ctx,opts[i][0],opts[i][1])) {
            fprintf(stderr,"DNSSEC option unsupported: %s\n",opts[i][0]); goto fail;
        }
    /* IANA root anchors KSK-2017 and KSK-2024. Never bootstrap from AD. */
    if (ub_ctx_add_ta(ctx,". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D") ||
        ub_ctx_add_ta(ctx,". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")) goto fail;
    return ctx;
fail:
    if (ctx) ub_ctx_delete(ctx);
    return NULL;
}
static bool wait_until(uint64_t deadline) {
    uint64_t now=dns_now_ms();
    if (now>=deadline || stopping) return false;
    if (dns_current) {
        pthread_mutex_unlock(&lock);
        dns_poll(NULL,0,deadline-now>2 ? 2 : (int)(deadline-now));
        pthread_mutex_lock(&lock);
        return true;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME,&ts);
    uint64_t ms=deadline-now;
    if (ms>25) ms=25;
    ts.tv_nsec+=(long)ms*1000000;
    if (ts.tv_nsec>=1000000000) { ts.tv_sec++; ts.tv_nsec-=1000000000; }
    pthread_cond_timedwait(&wake,&lock,&ts);
    return true;
}
/* A sweep through cold reserves must not evict a busy profile's keys.
 * Two recent validated client results earn priority over one-off contexts.
 * This only chooses a victim. The validator still owns every TTL. */
static unsigned keep_score(const struct slot *s,uint64_t now) {
    if (!s->ctx || s->epoch!=epoch || !s->last_success || now-s->last_success>=60000) return 0;
    bool regular=s->prior_success && now-s->prior_success<60000;
    return 1+2*regular+s->reserve;
}

/* A timing estimate is not a DNSSEC verdict. Only use fresh measurements
 * from this exact endpoint, profile and trust generation. */
unsigned validation_cost(const char *url,const char *profile,uint64_t revision,uint64_t now) {
    unsigned ms=0;
    pthread_mutex_lock(&lock);
    for (size_t i=0;i<SLOTS;i++) {
        struct slot *s=&slots[i];
        if (s->ctx && s->epoch==epoch && s->revision==revision &&
            s->last_success && now>=s->last_success && now-s->last_success<60000 &&
            !strcmp(s->profile,profile) && !strcmp(s->url,url)) {
            ms=s->verified_ms;
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    return ms;
}
static bool same_slot(const struct slot *s,const struct job *j,const char *profile,uint64_t revision) {
    return s->ctx && s->epoch==epoch && s->revision==revision &&
        !strcmp(s->profile,profile) && !strcmp(s->url,j->server->url);
}
static struct slot *acquire(struct job *j,const char *profile,uint64_t revision) {
    pthread_mutex_lock(&lock);
    /* One validation per live operation. Network waits yield. The pool
     * grows with demand and caps concurrency under CPU or memory pressure. */
    do {
        struct slot *s=NULL;
        bool found=false,temporary=false;
        uint64_t now=dns_now_ms();
        for (size_t i=0;i<SLOTS;i++) {
            struct slot *p=&slots[i];
            if (same_slot(p,j,profile,revision)) {
                s=p; found=true; break;
            }
            if (p->users) continue;
            if (!s || !p->ctx) s=p;
            else if (s->ctx) {
                unsigned score=keep_score(p,now),best=keep_score(s,now);
                if (score<best || (score==best && p->used<s->used)) s=p;
            }
        }
        for (struct slot *p=overflow;!found && p;p=p->next) {
            if (same_slot(p,j,profile,revision)) { s=p; found=true; }
        }
        if (j->warm && !found && (!s || (s->ctx && now-s->used<60000))) break;
        if (!s) {
            if (!j->info->retry) break;
            /* A real failure already consumed a leg. Never replay it or
             * discard its verdict when every cached context is pinned. */
            s=calloc(1,sizeof(*s));
            if (!s) break;
            temporary=true;
        }
        if (!found) {
            if (s->ctx) { ub_ctx_delete(s->ctx); stats.evictions++; }
            s->verified_ms=0;
            s->reserve=false;
            s->used=s->last_success=s->prior_success=0;
            s->ctx=make_context();
            if (!s->ctx) { if (temporary) free(s); break; }
            strcpy(s->profile,profile); strcpy(s->url,j->server->url);
            s->revision=revision; s->epoch=epoch;
            if (temporary) {
                s->next=overflow;
                overflow=s;
                stats.transient++;
            }
        }
        j->cold=!found;
        if (j->warm) warming=true;
        s->users++; stats.active++;
        if (stats.active-warming>stats.peak) stats.peak=stats.active-warming;
        pthread_mutex_unlock(&lock);
        return s;
    } while (false);
    if (!j->warm) {
        stats.busy++;
        j->c->validator_ticket=atomic_load(&validation_ticket);
    }
    pthread_mutex_unlock(&lock);
    return NULL;
}
/* Positive signed root and TLD material only. This is input to a fresh
 * validation, never a trust anchor, cached delegation verdict or client reply.
 * Restricted to the default public profile across its primary/fallback URLs. */
enum { KEY_COUNT=sizeof(void*)==4 ? 16 : 32, KEY_MAX=3900 };
struct public_key {
    char name[64];
    uint16_t kind;
    uint64_t stored;
    uint32_t ttl,expires;
    size_t size;
    uint8_t wire[];
};
static struct public_key *proofs[KEY_COUNT];
static unsigned cursor;
static uint64_t proof_hits,proof_saved;
static void expire_proofs(void) {
    uint64_t now=dns_now_ms();
    time_t wall=time(NULL);
    for (unsigned i=0;i<KEY_COUNT;i++) {
        struct public_key *k=proofs[i];
        if (k && ((now-k->stored+999)/1000>=k->ttl || wall>=k->expires)) {
            free(k); proofs[i]=NULL;
        }
    }
}
void delegation_prune(void) {
    pthread_mutex_lock(&lock);
    expire_proofs();
    pthread_mutex_unlock(&lock);
}
static bool public_zone(struct job *j,const struct dns_question *q) {
    return !*j->slot->profile && !j->slot->revision && !j->c->gateway_mode &&
           q->class_id==1 && (q->type==48 || q->type==43) &&
           !strchr(q->name,'.') && strlen(q->name)<64;
}
static void save_proof(struct job *j,uint8_t *wire,size_t len) {
    const struct dns_question *q=&j->question;
    if (!public_zone(j,q) || len>KEY_MAX || len<q->end || dns_u16(wire+8) ||
        dns_u16(wire+10) || (wire[2]&2) || (wire[3]&15)) return;
    uint32_t ttl;
    if (dns_age(wire,len,0,&ttl) || !ttl) return;
    uint32_t expiry=UINT32_MAX,now=(uint32_t)time(NULL);
    size_t pos=q->end;
    bool data=false,signed_set=false;
    for (unsigned i=0;i<dns_u16(wire+6);i++) {
        char owner[DNS_MAX_NAME];
        if (dns_name(wire,len,&pos,owner) || pos+10>len || strcmp(owner,q->name) ||
            dns_u16(wire+pos+2)!=1) return;
        unsigned kind=dns_u16(wire+pos),size=dns_u16(wire+pos+8);
        pos+=10;
        if (pos+size>len) return;
        if (kind==q->type) data=true;
        else if (kind==46 && size>18 && dns_u16(wire+pos)==q->type) {
            uint32_t end=dns_u32(wire+pos+8);
            if (end<=now || dns_u32(wire+pos+12)>now) return;
            if (end<expiry) expiry=end;
            signed_set=true;
        } else return;
        pos+=size;
    }
    if (!data || !signed_set) return;
    struct public_key *k=malloc(sizeof(*k)+len);
    if (!k) return;
    strcpy(k->name,q->name);
    k->kind=q->type; k->size=len; k->expires=expiry;
    k->ttl=ttl>3600 ? 3600 : ttl; k->stored=dns_now_ms();
    memcpy(k->wire,wire,len);
    pthread_mutex_lock(&lock);
    if (epoch==j->slot->epoch) {
        expire_proofs();
        unsigned i=0,empty=KEY_COUNT;
        for (;i<KEY_COUNT;i++) {
            if (!proofs[i]) { if (empty==KEY_COUNT) empty=i; }
            else if (proofs[i]->kind==q->type && !strcmp(proofs[i]->name,q->name)) break;
        }
        if (i==KEY_COUNT) i=empty<KEY_COUNT ? empty : cursor++%KEY_COUNT;
        free(proofs[i]); proofs[i]=k; k=NULL; proof_saved++;
    }
    pthread_mutex_unlock(&lock);
    free(k);
}
static size_t read_proof(struct job *j,const struct dns_question *q,uint8_t *buf,size_t cap) {
    if (!j->info->calls || !public_zone(j,q)) return 0;
    size_t len=0;
    pthread_mutex_lock(&lock);
    for (unsigned i=0;i<KEY_COUNT && j->slot->epoch==epoch;i++) {
        struct public_key *k=proofs[i];
        if (!k || k->kind!=q->type || strcmp(k->name,q->name) || k->size>cap) continue;
        uint64_t age=(dns_now_ms()-k->stored+999)/1000;
        if (age>=k->ttl || time(NULL)>=k->expires) {
            free(k); proofs[i]=NULL; break;
        }
        uint16_t id=dns_u16(buf);
        memcpy(buf,k->wire,k->size);
        dns_put16(buf,id);
        uint32_t ttl;
        if (!dns_age(buf,k->size,(uint32_t)age,&ttl)) { len=k->size; proof_hits++; }
        break;
    }
    pthread_mutex_unlock(&lock);
    return len;
}
static void purge_proofs(void) {
    for (unsigned i=0;i<KEY_COUNT;i++) { free(proofs[i]); proofs[i]=NULL; }
}
void delegation_clear(void) {
    struct ub_ctx *retired[SLOTS]={0};
    pthread_mutex_lock(&lock);
    epoch++; purge_proofs();
    for (unsigned i=0;i<SLOTS;i++) {
        if (!slots[i].ctx || slots[i].users) continue;
        retired[i]=slots[i].ctx;
        slots[i]=(struct slot){0};
        stats.evictions++;
        atomic_fetch_add(&validation_ticket,1);
    }
    pthread_mutex_unlock(&lock);
    for (unsigned i=0;i<SLOTS;i++) if (retired[i]) ub_ctx_delete(retired[i]);
}
void validation_close(void) {
    purge_proofs();
    struct slot *p=overflow;
    overflow=NULL;
    while (p) {
        struct slot *next=p->next;
        if (p->ctx) ub_ctx_delete(p->ctx);
        free(p);
        p=next;
    }
    for (size_t i=0;i<SLOTS;i++) if (slots[i].ctx) { ub_ctx_delete(slots[i].ctx); slots[i]=(struct slot){0}; }
}

/* Only share identical outstanding DNSSEC lookups. Each recipient still
 * validates the wire data. No independent lifetime for unverified keys. */
struct flight {
    struct slot *slot;
    char name[DNS_MAX_NAME];
    unsigned type,refs;
    int transport;
    bool done;
    uint8_t *bytes;
    size_t size;
};
static struct flight flights[INFLIGHT];
static void release_flight(struct flight *f) {
    if (!--f->refs) { free(f->bytes); memset(f,0,sizeof(*f)); }
}
/* Refuse excessive NSEC3 work before the validator can treat an
 * over-budget denial as an insecure delegation. */
static bool bounded_proof(const uint8_t *wire,size_t len) {
    struct dns_question question;
    if (dns_question(wire,len,&question)) return false;
    size_t pos=question.end;
    unsigned count=dns_u16(wire+6)+dns_u16(wire+8),work=0;
    for (unsigned i=0;i<count;i++) {
        char owner[DNS_MAX_NAME];
        if (dns_name(wire,len,&pos,owner) || pos+10>len) return false;
        unsigned type=dns_u16(wire+pos),size=dns_u16(wire+pos+8);
        pos+=10;
        if (pos+size>len) return false;
        if (type==50) {
            if (size<5 || dns_u16(wire+pos+2)>100) return false;
            work+=1+dns_u16(wire+pos+2);
            if (work>512) return false;
        }
        pos+=size;
    }
    return true;
}
/* The iterator asks again for each CNAME target. Keep the recursive
 * forwarder's answer for this job only. Supply one linked RRset to the
 * iterator, never to the client. DNSSEC still validates every hop. */
static void remember_chain(struct job *j,const uint8_t *wire,size_t len,struct dns_question *q) {
    if (q->type!=1 && q->type!=28) return;
    free(j->chain);
    j->chain=NULL;
    if (len>4096 || (wire[3]&15) || dns_u16(wire+6)<2 || dns_u16(wire+6)>32) return;
    struct dns_question first;
    if (dns_question(wire,len,&first)) return;
    size_t pos=first.end;
    if (dns_name(wire,len,&pos,NULL) || pos+10>len || dns_u16(wire+pos)!=5) return;
    j->chain=malloc(len);
    if (!j->chain) return;
    memcpy(j->chain,wire,len);
    j->chain_len=len;
    j->chain_at=dns_now_ms();
}

static size_t chain_answer(struct job *j,uint8_t *buf,size_t cap,struct dns_question *q) {
    const uint8_t *in=j->chain;
    if (!in || q->type!=j->question.type) return 0;
    struct dns_question link;
    if (dns_question(in,j->chain_len,&link) || link.type!=q->type) return 0;
    uint64_t age=(dns_now_ms()-j->chain_at)/1000;
    size_t pos=link.end,out=q->end;
    uint8_t *dst=j->wire;
    unsigned count=0;
    bool alias=false;
    /* Only plain, ordered CNAMEs and a terminal address set. For signed
     * sets, DNAME, unrelated owners or malformed data use normal I/O. */
    bool terminal=false;
    for (unsigned i=0;i<dns_u16(in+6);i++) {
        char owner[DNS_MAX_NAME];
        if (dns_name(in,j->chain_len,&pos,owner) || pos+10>j->chain_len ||
            strcmp(owner,link.name) || dns_u16(in+pos+2)!=1) return 0;
        unsigned type=dns_u16(in+pos),size=dns_u16(in+pos+8);
        uint32_t ttl=dns_u32(in+pos+4);
        pos+=10;
        if (pos+size>j->chain_len || ttl<=age) return 0;
        const uint8_t *data=in+pos;
        uint8_t expanded[512];
        if (type==5 && !terminal) {
            size_t end=pos;
            if (dns_name(in,j->chain_len,&end,link.name) || end!=pos+size ||
                !strcmp(link.name,owner)) return 0;
        } else if (type==q->type && size==(type==1 ? 4 : 16)) terminal=true;
        else return 0;
        pos+=size;
        if (strcmp(owner,q->name)) continue;
        if (!i || alias) return 0; /* Never replay the original or a loop. */
        if (type==5) {
            alias=true;
            size_t n=dns_make_question(expanded,link.name,type,0);
            if (!n || count) return 0;
            data=expanded+12;
            size=n-16;
        }
        if (out+12+size>cap || out+12+size>DNS_MAX_PACKET) return 0;
        dns_put16(dst+out,0xc00c);
        dns_put16(dst+out+2,type);
        dns_put16(dst+out+4,1);
        dns_put32(dst+out+6,ttl-age);
        dns_put16(dst+out+10,size);
        memcpy(dst+out+12,data,size);
        out+=12+size;
        count++;
    }
    if (!count) return 0;
    memcpy(dst,buf,q->end);
    dns_put16(dst+2,0x8180);
    dns_put16(dst+6,count);
    memset(dst+8,0,4);
    memcpy(buf,dst,out);
    return out;
}
/* Copy one endpoint under the profile lock. Never borrow a live worker socket. */
static bool proof_peer(struct job *j,size_t *cursor,struct upstream *peer) {
    struct configuration *root=shared_config(j->c);
    bool found=false;
    pthread_mutex_lock(&health_lock);
    struct named_profile *p=NULL;
    if (*j->slot->profile) {
        p=named_find(root->profiles,j->slot->profile);
        if (!p || root->group_revision!=j->slot->revision) goto done;
    }
    size_t reserve=p ? p->pool[1].count : root->fallback_count;
    size_t total=reserve+(p ? p->pool[0].count : root->upstream_count);
    while (*cursor<total) {
        size_t i=(*cursor)++;
        bool fallback=i<reserve;
        if (!fallback) i-=reserve;
        const char *url=p ? root->group_servers[p->pool[fallback].index[i]].url :
            (fallback ? root->fallbacks : root->upstreams)[i].url;
        if (!strcmp(url,j->server->url) || group_upstream_init(peer,url)) continue;
        if (!profile_local_server(peer)) { found=true; break; }
        upstream_free(peer);
    }
done:
    pthread_mutex_unlock(&health_lock);
    return found;
}

static size_t exchange(struct job *j,uint8_t *buf,size_t n,size_t cap,struct dns_question *q) {
    struct flight *owner=NULL;
    bool aux=q->type==43 || q->type==48;
    if (aux) {
        pthread_mutex_lock(&lock);
        for (unsigned i=0;i<INFLIGHT;i++) {
            struct flight *f=&flights[i];
            if (!f->refs) { owner=f; continue; }
            if (f->slot!=j->slot || f->type!=q->type || strcmp(f->name,q->name)) continue;
            f->refs++;
            while (!f->done && wait_until(j->deadline)) {}
            size_t len=f->size<=cap ? f->size : 0;
            if (len) { memcpy(buf,f->bytes,len); j->info->joined++; }
            if (f->done) j->transport=f->transport;
            release_flight(f);
            pthread_mutex_unlock(&lock);
            return len;
        }
        if (owner) {
            owner->refs=1; owner->slot=j->slot; owner->type=q->type; strcpy(owner->name,q->name);
        }
        pthread_mutex_unlock(&lock);
    }
    struct configuration *c=j->c;
    struct upstream *s=j->server;
    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    size_t len=0;
    buf[2]|=1; buf[3]=0x30;
    /* A joined key may already be available. Only check the RTT before
     * starting a new network exchange, after the shared-flight lookup. */
    unsigned rtt=j->info->initial.rtt_ms;
    uint64_t now=dns_now_ms();
    if (aux && !j->warm && j->info->calls>1 &&
        (now>=j->deadline || rtt>j->deadline-now)) j->info->proof_budget=true;
    int rc=j->info->proof_budget ? -1 : *j->slot->profile && !j->warm && j->info->calls==1 ?
        group_server_exchange(c,s,0,buf,n,j->wire,&len,j->deadline,NULL,false,false) :
        upstream_exchange(s,&boot,*c->settings->cafile ? c->settings->cafile : NULL,buf,n,j->wire,&len,j->deadline);
    if (j->info->calls==1) j->info->initial=s->health.wire;
    if ((!rc || rc==UPSTREAM_DNS_ERROR) && len>=12 && !j->info->upstream_ede) {
        j->info->upstream_ede=dns_transport_ede(j->wire,len);
        j->info->no_authority=(j->wire[3]&15)==2 && j->info->upstream_ede==22;
    }
    if (rc && rc!=UPSTREAM_DNS_ERROR) {
        if (!j->info->proof_budget) j->transport=rc;
        len=0;
    }
    /* Retry only truncated validator lookups, never the client's own DS/DNSKEY. */
    if (aux && len>=12 && (j->wire[2]&2) && (j->warm ||
        q->type!=j->question.type || strcmp(q->name,j->question.name))) {
        len=0;
        size_t cursor=0;
        struct upstream peer;
        while (j->info->calls+j->info->alias_hits+j->info->proof_hits<MAX_SEND &&
               !dns_cancelled() && dns_now_ms()<j->deadline && proof_peer(j,&cursor,&peer)) {
            j->info->calls++;
            j->info->aux++;
            rc=upstream_exchange(&peer,&boot,*c->settings->cafile ? c->settings->cafile : NULL,
                                 buf,n,j->wire,&len,j->deadline);
            upstream_free(&peer);
            if (!rc && len>=12 && len<=cap && !(j->wire[2]&2) &&
                (!(j->wire[3]&15) || (j->wire[3]&15)==3) && bounded_proof(j->wire,len)) break;
            len=0;
        }
        if (!len) j->truncated_proof=true;
    }
    if (len<12 || len>cap || (j->wire[2]&2) || !bounded_proof(j->wire,len)) len=0;
    if (len) {
        j->wire[3]&=~0x20;
        memcpy(buf,j->wire,len);
    }
    if (owner) {
        pthread_mutex_lock(&lock);
        if (len && owner->refs>1 && (owner->bytes=malloc(len))) {
            memcpy(owner->bytes,buf,len); owner->size=len;
        }
        owner->transport=j->transport;
        owner->done=true;
        release_flight(owner);
        pthread_cond_broadcast(&wake);
        pthread_mutex_unlock(&lock);
    }
    return len;
}

int sdm_dnssec_do(void) { return current_job() && current_job()->want_do; }
void sdm_dnssec_result(int verdict) { if (current_job()) current_job()->verdict=verdict; }
size_t sdm_dnssec_exchange(unsigned char *buf,size_t n,size_t cap) {
    struct job *j=current_job();
    struct dns_question q;
    if (!j || j->failed || dns_cancelled() ||
        j->info->calls+j->info->alias_hits+j->info->proof_hits>=MAX_SEND || dns_question(buf,n,&q) || q.class_id!=1) return 0;
    bool key=q.type==43 || q.type==48;
    bool proof_step=key && !j->warm && j->info->calls>0;
    if (dns_now_ms()>=j->deadline) {
        if (proof_step) {
            j->info->proof_budget=true;
            snprintf(j->info->reason,sizeof(j->info->reason),"%s %.180s",q.type==43?"DS":"DNSKEY",*q.name?q.name:".");
        }
        return 0;
    }
    size_t proof=read_proof(j,&q,buf,cap);
    if (proof) { j->info->proof_hits++; return proof; }
    size_t cached=chain_answer(j,buf,cap,&q);
    if (cached) { j->info->alias_hits++; return cached; }
    /* Grant extra time once per client, only after a useful PTR reply
     * actually needs an uncached DS/DNSKEY. Keep the existing reserve. */
    if (proof_step && j->question.type==12 && j->info->proof_deadline &&
        j->c->ptr_limit>j->c->request_deadline) {
        j->deadline+=j->c->ptr_limit-j->c->request_deadline;
        j->c->request_deadline=j->c->ptr_limit;
    }
    j->info->calls++;
    uint64_t before=dns_now_ms();
    /* A measured late key reply may borrow only half of the remaining
     * failover window. Never extend the client deadline or PTR allowance. */
    if (proof_step && j->question.type!=12 && j->info->proof_deadline &&
        j->server->quic && j->deadline<j->info->client_deadline && before<j->deadline) {
        unsigned extra=quic_reserve(j->server->url,q.type,before);
        uint64_t cap=before+(j->info->client_deadline-before)/2;
        uint64_t target=before+extra;
        if (target>cap) target=cap;
        if (target>j->deadline) j->deadline=target;
    }
    size_t len=exchange(j,buf,n,cap,&q);
    if (len && !j->warm) remember_chain(j,buf,len,&q);
    if (len && j->info->calls==1 && j->info->proof_deadline>j->deadline &&
        !(buf[2]&2) && ((buf[3]&15)==0 || (buf[3]&15)==3))
        j->deadline=j->info->proof_deadline;
    unsigned ms=dns_now_ms()-before;
    if (j->info->calls==1) j->info->first_ms=ms;
    if (proof_step && !len) {
        if (dns_now_ms()>=j->deadline || (j->transport && j->server->health.timed_out))
            j->info->proof_budget=true;
        snprintf(j->info->reason,sizeof(j->info->reason),"%s %.180s",q.type==43?"DS":"DNSKEY",*q.name?q.name:".");
    }
    j->info->net_ms+=ms;
    if (q.type==43 || q.type==48) { j->info->aux++; j->info->key_ms+=ms; }
    /* An upstream error is not proof of an invalid signature. This
     * applies equally to the owner and followers of a shared key fetch. */
    if (!len || ((buf[3]&15)!=0 && (buf[3]&15)!=3)) {
        j->failed=true;
        if (key) j->incomplete=true;
        if (q.type==48 && !*q.name) j->retire_context=true;
        if (key && len && (buf[3]&15)==2) {
            j->retire_context=true;
            snprintf(j->info->reason,sizeof(j->info->reason),"%s %.180s SERVFAIL",
                     q.type==43?"DS":"DNSKEY",*q.name?q.name:".");
        }
    }
    return len;
}
bool query_do(uint8_t *query,size_t size,size_t end) {
    return size>=end+11 && !dns_u16(query+6) && !dns_u16(query+8) && dns_u16(query+10)==1 &&
        query[end]==0 && dns_u16(query+end+1)==41 && (query[end+7]&128);
}
int validate_exchange(struct configuration *c,struct upstream *server,const char *profile,uint64_t revision,
                      uint8_t *query,size_t size,uint8_t *answer,size_t *length,uint64_t deadline,
                      struct validation_info *info,bool warm) {
    struct job j={.c=c,.server=server,.deadline=deadline,.info=info,.warm=warm};
    *length=0;
    info->state="unconfirmed";
    if (strlen(profile)>=sizeof(slots[0].profile) || dns_question(query,size,&j.question) || j.question.class_id!=1) return -1;
    j.want_do=warm || query_do(query,size,j.question.end);
    uint64_t start=dns_now_ms(),cpu=task_cpu_us();
    j.slot=acquire(&j,profile,revision);
    uint64_t admitted=dns_now_ms();
    info->wait_ms=(unsigned)(admitted-start);
    if (!j.slot) {
        info->state="busy";
        info->elapsed_ms=info->wait_ms;
        return GROUP_DEFERRED;
    }
    if (info->client_deadline) {
        uint64_t end=deadline+info->wait_ms;
        j.deadline=end<info->client_deadline ? end : info->client_deadline;
        if (info->proof_deadline && admitted<info->client_deadline)
            info->proof_deadline=admitted+(info->client_deadline-admitted)/2;
    }
    struct ub_result *res=NULL;
    int result=-1;
    if (!warm && j.question.type!=48 && j.question.type!=43)
        dnssec_hint(server->url,profile,revision,j.question.name,j.deadline,j.cold);
    j.wire=answer; /* Caller owns DNS_MAX_PACKET until ub_resolve returns. */
    void **binding=dns_current ? &dns_current->validation : &standalone_job;
    *binding=&j;
    if (dns_current) dns_current->scope=j.slot;
    int rc=admitted>=j.deadline ? -1 : ub_resolve(j.slot->ctx,*j.question.name ? j.question.name : ".",j.question.type,1,&res);
    *binding=NULL;
    if (dns_current) dns_current->scope=NULL;
    free(j.chain);
    uint64_t now=dns_now_ms();
    if (info->calls && now>=admitted+info->first_ms)
        info->proof_ms=now-admitted-info->first_ms;
    if (info->proof_budget) info->state="deadline";
    else if (j.transport) { result=j.transport; info->state="transport"; }
    else if (now>=j.deadline) info->state="deadline";
    else if (j.incomplete) info->state="missing";
    else if (!j.failed && !rc && res && res->bogus) {
        const char *why=res->why_bogus;
        /* Concurrent validators can still observe a failed lookup in this context. */
        if (why && strstr(why,"SERVFAIL in cache") &&
            (strstr(why,"no DNSKEY rrset") || strstr(why,"No DNSKEY record") || strstr(why,"no DS ")))
            j.incomplete=j.retire_context=true;
        if (why && c->attempts) {
            /* The forwarding address belongs to the libunbound shim, not
             * the actual resolver. The attempt already identifies the URL. */
            const char *detail=strstr(why,">: ");
            detail=detail ? detail+3 : why;
            static const char prefix[]="from 192.0.2.1 ";
            if (!strncmp(detail,prefix,sizeof(prefix)-1)) detail+=sizeof(prefix)-1;
            const char *shim=strstr(detail," from 192.0.2.1");
            if (shim) snprintf(info->reason,sizeof(info->reason),"%.*s%s",
                              (int)(shim-detail),detail,shim+strlen(" from 192.0.2.1"));
            else snprintf(info->reason,sizeof(info->reason),"%s",detail);
        }
        info->state=why && strstr(why,"expired") ? "expired" :
            j.incomplete || (why && (strstr(why,"no signatures") || strstr(why,"missing"))) ? "missing" : "bogus";
    } else if (!rc && res && j.verdict && !j.failed && res->answer_packet &&
               res->answer_len>=12 && res->answer_len<=DNS_MAX_PACKET &&
               (res->rcode==0 || res->rcode==3) && !dns_validate(res->answer_packet,res->answer_len)) {
        struct dns_question echoed;
        if (!dns_question(res->answer_packet,res->answer_len,&echoed) &&
            !strcmp(echoed.name,j.question.name) && echoed.type==j.question.type && echoed.class_id==1) {
            *length=(size_t)res->answer_len;
            memcpy(answer,res->answer_packet,*length);
            memcpy(answer,query,2);
            if (echoed.end==j.question.end) memcpy(answer+12,query+12,echoed.end-12);
            /* Suppress the empty OPT generated for the internal EDNS client. */
            if (!dns_u16(query+10) && *length>=echoed.end+11 && dns_u16(answer+10)==1 &&
                !memcmp(answer+*length-11,"\0\0\051",3) && !dns_u16(answer+*length-2)) {
                dns_put16(answer+10,0);
                if (!dns_validate(answer,*length-11)) *length-=11;
                else dns_put16(answer+10,1);
            }
            if (j.verdict==1) save_proof(&j,answer,*length);
            answer[3]&=~0x30;
            if (j.verdict==1 && ((query[3]&0x20) || j.want_do)) answer[3]|=0x20;
            info->state=j.verdict==1 ? "secure" : "insecure";
            result=0;
        }
    }
    if (res) ub_resolve_free(res);
    info->elapsed_ms=now-start;
    info->cpu_us=task_cpu_us()-cpu;
    pthread_mutex_lock(&lock);
    /* Retire only this context: libunbound can cache failed DS and DNSKEY lookups. */
    if (j.retire_context) j.slot->epoch=epoch-1;
    if (j.truncated_proof) stats.truncated_proofs++;
    if (warm) stats.warm++;
    else {
        stats.cpu_us+=info->cpu_us;
        stats.key_ms+=info->key_ms;
        stats.keys+=info->aux;
        stats.joined+=info->joined;
        if (!result) {
            /* Exclude queue time, warm-ups, cache-only hits and failed legs.
             * Elapsed already contains DS/DNSKEY and transport setup. */
            if (info->calls) {
                unsigned ms=info->elapsed_ms-info->wait_ms;
                unsigned prior=j.slot->verified_ms;
                j.slot->verified_ms=prior && now>=j.slot->last_success && now-j.slot->last_success<60000 ?
                    (3*prior+ms+2)/4 : ms;
            }
            j.slot->reserve=info->reserve;
            j.slot->prior_success=j.slot->last_success;
            j.slot->last_success=dns_now_ms();
            if (!info->calls) stats.hits++;
        }
        if (!result && j.verdict==1) stats.secure++;
        else if (!result) stats.insecure++;
        else if (!strcmp(info->state,"deadline")) stats.deadline++;
        else if (j.transport) stats.transport++;
        else if (!strcmp(info->state,"expired")) stats.expired++;
        else if (!strcmp(info->state,"bogus")) stats.bogus++;
        else stats.missing++;
    }
    if (warm) warming=false;
    j.slot->used=dns_now_ms(); j.slot->users--; stats.active--;
    struct slot *retired=NULL;
    struct ub_ctx *obsolete=NULL;
    if (!j.slot->users) {
        struct slot **link=&overflow;
        while (*link && *link!=j.slot) link=&(*link)->next;
        if (*link) {
            retired=*link;
            *link=retired->next;
        } else {
            if (j.slot->epoch!=epoch) {
                obsolete=j.slot->ctx;
                *j.slot=(struct slot){0};
                stats.evictions++;
            }
            atomic_fetch_add(&validation_ticket,1);
        }
    }
    pthread_mutex_unlock(&lock);
    if (retired) { ub_ctx_delete(retired->ctx); free(retired); }
    if (obsolete) ub_ctx_delete(obsolete);
    return result;
}
void validation_fallback(void) {
    pthread_mutex_lock(&lock);
    stats.fallback++;
    pthread_mutex_unlock(&lock);
}
void validation_stats(struct json_object *out) {
    struct json_object *o=json_object_new_object();
    pthread_mutex_lock(&lock);
    unsigned used=0;
    for (struct slot *p=overflow;p;p=p->next) used++;
    for (unsigned i=0;i<SLOTS;i++) if (slots[i].ctx) used++;
    json_number(o,"cache_limit_kib",used*144);
    json_number(o,"contexts",used);
    json_number(o,"proof_hits",proof_hits);
    json_number(o,"proof_saved",proof_saved);
#define FIELD(x) json_number(o,#x,stats.x)
    FIELD(truncated_proofs); FIELD(secure); FIELD(insecure); FIELD(bogus); FIELD(expired); FIELD(missing);
    FIELD(transport); FIELD(deadline); FIELD(hits); FIELD(joined); FIELD(keys); FIELD(key_ms);
    FIELD(cpu_us); FIELD(fallback); FIELD(warm); FIELD(active); FIELD(busy);
    FIELD(peak); FIELD(transient); FIELD(evictions);
#undef FIELD
    pthread_mutex_unlock(&lock);
    json_object_object_add(out,"local_dnssec",o);
}
