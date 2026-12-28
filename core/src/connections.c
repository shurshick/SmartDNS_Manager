/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

/* Only idle handles live here. QUIC shares streams inside quic.c. Never do I/O
 * under the pool lock. */
enum { AI_NORMAL_SLOTS=4, AI_IDLE_SLOTS=AI_NORMAL_SLOTS+DNS_AI_SERVICE_COUNT };
struct spare_slot { char url[251]; uint64_t retry_at; };
static struct spare_slot spares[DNS_AI_SERVICE_COUNT];
enum { ORDINARY_SLOTS=8, BURST_START=AI_IDLE_SLOTS+ORDINARY_SLOTS,
       ROUTE_SLOTS=BURST_START+WORKER_MAX-1 };
static struct upstream *idle_routes[ROUTE_SLOTS];
static pthread_mutex_t idle_lock=PTHREAD_MUTEX_INITIALIZER;

static void dispose_route(struct upstream *s) {
    if (s) { upstream_free(s); free(s); }
}
static unsigned ready_slot(const char *url,bool ai,bool short_idle) {
    uint64_t now=dns_now_ms();
    unsigned first=ai ? 0 : AI_IDLE_SLOTS;
    unsigned end=ai ? ROUTE_SLOTS : BURST_START;
    for (unsigned i=first;i<end;i++) {
        struct upstream *s=idle_routes[i];
        if (!s || s->public_only!=ai || (!ai && s->short_idle!=short_idle) ||
            strcmp(s->url,url)) continue;
        uint64_t idle_ms=upstream_idle_ms(s,i>=BURST_START);
        if (idle_ms && now<s->last_used+idle_ms) return i;
    }
    return ROUTE_SLOTS;
}

bool ai_route_ready(const char *url) {
    pthread_mutex_lock(&idle_lock);
    bool ready=ready_slot(url,true,false)!=ROUTE_SLOTS;
    pthread_mutex_unlock(&idle_lock);
    return ready;
}
static struct upstream *take_idle_route(const char *url,bool ai,bool short_idle) {
    struct upstream *s=NULL;
    pthread_mutex_lock(&idle_lock);
    unsigned i=ready_slot(url,ai,short_idle);
    if (i<ROUTE_SLOTS) {
        s=idle_routes[i];
        idle_routes[i]=NULL;
        if (ai && i>=AI_NORMAL_SLOTS && i<AI_IDLE_SLOTS) {
            struct spare_slot *slot=&spares[i-AI_NORMAL_SLOTS];
            uint64_t busy=dns_now_ms()+AI_RECOVERY_CLIENT_MS;
            if (slot->retry_at<busy) slot->retry_at=busy;
        }
    }
    pthread_mutex_unlock(&idle_lock);
    return s;
}
struct upstream *take_route(const char *url,bool ai) {
    return take_idle_route(url,ai,true);
}

static unsigned free_or_oldest(unsigned first,unsigned end) {
    unsigned oldest=first;
    for (unsigned i=first;i<end;i++) {
        if (!idle_routes[i]) return i;
        if (idle_routes[i]->last_used<idle_routes[oldest]->last_used) oldest=i;
    }
    return oldest;
}
void return_route(struct upstream *s) {
    if (!s->tls && !s->quic) { dispose_route(s); return; }
    if (!s->public_only && stopping) { dispose_route(s); return; }
    pthread_mutex_lock(&idle_lock);
    unsigned first=s->public_only ? 0 : AI_IDLE_SLOTS;
    unsigned end=s->public_only ? AI_NORMAL_SLOTS : BURST_START;
    unsigned slot=free_or_oldest(first,end);
    for (unsigned i=first;i<end;i++) {
        if (idle_routes[i] && (s->public_only || idle_routes[i]->short_idle==s->short_idle) &&
            !strcmp(idle_routes[i]->url,s->url)) {
            slot=i;
            break;
        }
    }
    if (!s->public_only) {
        struct upstream *old=idle_routes[slot];
        if (old && old->short_idle==s->short_idle && !strcmp(old->url,s->url) &&
            (!s->quic || (old->quic && quic_idle_ms(old->quic) && old->last_used>=s->last_used))) {
            pthread_mutex_unlock(&idle_lock);
            dispose_route(s);
            return;
        }
        idle_routes[slot]=s;
        pthread_mutex_unlock(&idle_lock);
        dispose_route(old);
        return;
    }
    for (unsigned i=0;i<DNS_AI_SERVICE_COUNT;i++) {
        if (!strcmp(spares[i].url,s->url)) {
            slot=AI_NORMAL_SLOTS+i;
            s->short_idle=false;
            break;
        }
    }
    if (idle_routes[slot] && !strcmp(idle_routes[slot]->url,s->url)) {
        if (s->tls) slot=free_or_oldest(BURST_START,ROUTE_SLOTS);
        else if (slot<end) {
            unsigned matches=0,empty=ROUTE_SLOTS;
            for (unsigned i=first;i<end;i++) {
                if (!idle_routes[i]) empty=i;
                else if (!strcmp(idle_routes[i]->url,s->url)) matches++;
            }
            if (matches==1 && empty<ROUTE_SLOTS) slot=empty;
        }
    }
    struct upstream *old=idle_routes[slot];
    idle_routes[slot]=s;
    pthread_mutex_unlock(&idle_lock);
    dispose_route(old);
}
/* Keep one DoT fallback socket per parallel validator. Only the owner
 * touches SSL. Discard excess sockets outside the pool lock. */
enum { DOT_SLOTS=sizeof(void*)==4 ? 3 : 6 };
static struct upstream *reserve_dot[DOT_SLOTS];
/* Called with idle_lock held. */
static unsigned ready_dot(const char *url) {
    unsigned best=DOT_SLOTS;
    uint64_t now=dns_now_ms();
    for (unsigned i=0;i<DOT_SLOTS;i++) {
        struct upstream *s=reserve_dot[i];
        if (s && now<=s->last_used+upstream_idle_ms(s,false) && !strcmp(s->url,url) &&
            (best==DOT_SLOTS || s->last_used>reserve_dot[best]->last_used)) best=i;
    }
    return best;
}
bool ordinary_ready(const char *url,bool short_idle,bool reserve) {
    pthread_mutex_lock(&idle_lock);
    bool ready=reserve ? ready_dot(url)!=DOT_SLOTS : ready_slot(url,false,short_idle)!=ROUTE_SLOTS;
    pthread_mutex_unlock(&idle_lock);
    return ready;
}

/* Preserve the caller's URL, health and trace. The first address belongs
 * to the socket, so move the address list and its lifetime with it. */
static void move_session(struct upstream *to,struct upstream *from) {
    to->tls=from->tls;
    to->quic=from->quic;
    to->fd=from->fd;
    to->quic_port=from->quic_port;
    to->last_used=from->last_used;
    to->isolation_mark=from->isolation_mark;
    memcpy(to->addresses,from->addresses,sizeof(to->addresses));
    to->address_count=from->address_count;
    to->address_expires=from->address_expires;
    from->tls=NULL; from->quic=NULL; from->fd=-1;
}

struct upstream *take_session(struct upstream *s,bool reserve) {
    struct upstream *idle;
    if (reserve) {
        pthread_mutex_lock(&idle_lock);
        unsigned best=ready_dot(s->url);
        idle=best<DOT_SLOTS ? reserve_dot[best] : NULL;
        if (idle) reserve_dot[best]=NULL;
        pthread_mutex_unlock(&idle_lock);
    } else {
        idle=take_idle_route(s->url,false,s->short_idle);
    }
    if (idle) move_session(s,idle);
    /* Reuse the detached entry when the exchange returns the session. */
    return idle;
}

void park_session(struct upstream *s,struct upstream *idle,bool reserve) {
    if ((!s->tls && !s->quic) || (reserve && s->health.failed) || stopping) {
        upstream_disconnect(s);
        dispose_route(idle);
        return;
    }
    if (idle) move_session(idle,s);
    else {
        idle=malloc(sizeof(*idle));
        if (!idle) { upstream_disconnect(s); return; }
        *idle=*s;
        upstream_retain_url(idle);
        idle->trace=NULL;
        s->tls=NULL; s->quic=NULL; s->fd=-1;
    }
    if (!reserve) { return_route(idle); return; }
    pthread_mutex_lock(&idle_lock);
    unsigned slot=0;
    for (unsigned i=0;i<DOT_SLOTS;i++) {
        if (!reserve_dot[i]) { slot=i; break; }
        if (reserve_dot[i]->last_used<reserve_dot[slot]->last_used) slot=i;
    }
    struct upstream *old=reserve_dot[slot];
    reserve_dot[slot]=idle;
    pthread_mutex_unlock(&idle_lock);
    dispose_route(old);
}

void maintain_routes(bool shutdown_pool) {
    uint64_t now=dns_now_ms();
    for (unsigned i=0;i<DOT_SLOTS;i++) {
        pthread_mutex_lock(&idle_lock);
        struct upstream *idle=reserve_dot[i];
        if (idle && (shutdown_pool || now>idle->last_used+upstream_idle_ms(idle,false))) reserve_dot[i]=NULL;
        else idle=NULL;
        pthread_mutex_unlock(&idle_lock);
        dispose_route(idle);
    }
    for (unsigned i=0;i<ROUTE_SLOTS;i++) {
        pthread_mutex_lock(&idle_lock);
        struct upstream *s=idle_routes[i];
        bool expired=s && (shutdown_pool || now>s->last_used+upstream_idle_ms(s,i>=BURST_START));
        if (s && (expired || s->quic)) idle_routes[i]=NULL;
        else s=NULL;
        pthread_mutex_unlock(&idle_lock);
        if (!s) continue;
        if (expired) dispose_route(s);
        else { quic_maintain(s); return_route(s); }
    }
}

/* Bounded set of verified spares. Several profiles may share them. The
 * worker takes a copy because /ai-health can replace the strings during I/O. */
struct spare_list {
    char url[DNS_AI_SERVICE_COUNT][251];
    unsigned count;
};
static void list_spares(const struct host_table *hosts,struct spare_list *list) {
    list->count=0;
    pthread_rwlock_rdlock(&hosts_lock);
    pthread_mutex_lock(&cache_lock);
    time_t wall=time(NULL);
    uint64_t now=dns_now_ms();
    /* Cover every primary spare first, then use free slots for deeper backups. */
    for (unsigned depth=0;depth<AI_STANDBYS && list->count<DNS_AI_SERVICE_COUNT;depth++)
    for (unsigned i=1;i<DNS_AI_PROFILE_COUNT && list->count<DNS_AI_SERVICE_COUNT;i++) {
        if (!hosts->ai_routes[i]) continue;
        unsigned rank=0;
        for (unsigned j=0;j<AI_STANDBYS;j++) {
            const char *url=hosts->ai_standby[i][j];
            if (!url || hosts->ai_standby_until[i][j]<=wall || ai_blocked(&ai_states[i]->circuit.reserve[j],now))
                continue;
            if (rank++!=depth) continue;
            unsigned k=0;
            while (k<list->count && strcmp(list->url[k],url)) k++;
            if (k==list->count && strlen(url)<sizeof(list->url[0]))
                strcpy(list->url[list->count++],url);
            break;
        }
    }
    pthread_mutex_unlock(&cache_lock);
    pthread_rwlock_unlock(&hosts_lock);
}

/* Only worker 3 prepares spares, and only when its work queue is empty.
 * No DNS/cache/queue lock is held for network operations. */
void prepare_spare(struct configuration *config,const struct host_table *hosts,uint8_t *answer) {
    struct spare_list list;
    list_spares(hosts,&list);
    struct upstream *discard[DNS_AI_SERVICE_COUNT]={0};
    uint64_t now=dns_now_ms();
    unsigned pick=AI_IDLE_SLOTS;
    char target[251]="";
    pthread_mutex_lock(&idle_lock);
    for (unsigned i=AI_NORMAL_SLOTS;i<AI_IDLE_SLOTS;i++) {
        unsigned k=0;
        while (k<list.count && strcmp(spares[i-AI_NORMAL_SLOTS].url,list.url[k])) k++;
        if (k==list.count) {
            discard[i-AI_NORMAL_SLOTS]=idle_routes[i];
            idle_routes[i]=NULL;
            spares[i-AI_NORMAL_SLOTS]=(struct spare_slot){0};
        }
    }
    for (unsigned k=0;k<list.count;k++) {
        unsigned slot=0;
        while (slot<DNS_AI_SERVICE_COUNT && strcmp(spares[slot].url,list.url[k])) slot++;
        if (slot==DNS_AI_SERVICE_COUNT) {
            slot=0;
            while (slot<DNS_AI_SERVICE_COUNT && *spares[slot].url) slot++;
            if (slot==DNS_AI_SERVICE_COUNT) break;
            strcpy(spares[slot].url,list.url[k]);
            for (unsigned j=0;j<AI_NORMAL_SLOTS;j++) {
                if (idle_routes[j] && !strcmp(idle_routes[j]->url,list.url[k])) {
                    idle_routes[j]->short_idle=false;
                    idle_routes[AI_NORMAL_SLOTS+slot]=idle_routes[j];
                    idle_routes[j]=NULL;
                    break;
                }
            }
        }
        unsigned i=AI_NORMAL_SLOTS+slot;
        if (pick==AI_IDLE_SLOTS && !idle_routes[i] && now>=spares[slot].retry_at) {
            pick=i;
            strcpy(target,list.url[k]);
            spares[slot].retry_at=now+30000;
        }
    }
    pthread_mutex_unlock(&idle_lock);
    for (unsigned i=0;i<DNS_AI_SERVICE_COUNT;i++) dispose_route(discard[i]);
    if (pick==AI_IDLE_SLOTS || stopping) return;

    struct upstream *s=malloc(sizeof(*s));
    if (!s || upstream_init(s,target)) { free(s); return; }
    s->public_only=true;
    uint8_t question[512];
    size_t size=dns_make_question(question,"example.com",1,0),length=0;
    struct bootstrap_servers boot={config->bootstrap_addresses,config->bootstrap_count};
    /* Optional setup can outlast a client, but must not occupy the fourth
     * worker for a full scheduled-probe timeout when a standby is unreachable. */
    int rc=upstream_exchange(s,&boot,*config->settings->cafile ? config->settings->cafile : NULL,
                             question,size,answer,&length,dns_now_ms()+1500U);
    if (!rc && !stopping && (s->tls || s->quic) && !(answer[3]&15)) {
        list_spares(hosts,&list);
        for (unsigned k=0;k<list.count;k++) {
            if (strcmp(target,list.url[k])) continue;
            pthread_mutex_lock(&idle_lock);
            if (!idle_routes[pick]) { idle_routes[pick]=s; s=NULL; }
            pthread_mutex_unlock(&idle_lock);
            break;
        }
    }
    dispose_route(s);
}
