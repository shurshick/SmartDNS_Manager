/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

static pthread_t verifier;
static pthread_cond_t available=PTHREAD_COND_INITIALIZER;
static int cancel_pair[2]={-1,-1};
static bool running;

/* Never let a bootstrap reply turn a public resolver into a local exception. */
bool profile_local_server(const struct upstream *server) {
    struct upstream_health h={0};
    profile_local_literal(&h,server->host);
    return h.dnssec==DNSSEC_LOCAL;
}

/* Warm a TLD on a separate connection while the foreground fetches the
 * RRset. Only copy immutable identifiers, never retain a worker pointer. */
struct key_job {
    char url[2048],profile[49],tld[64];
    uint64_t revision,until,again,last;
    unsigned hits;
};
static struct key_job jobs[8];

void dnssec_hint(const char *url,const char *profile,uint64_t revision,const char *name,uint64_t until,bool cold) {
    const char *dot=strrchr(name,'.');
    if (!dot || !dot[1] || strlen(dot+1)>63 || strlen(profile)>=49) return;
    uint64_t now=dns_now_ms();
    pthread_mutex_lock(&health_lock);
    /* Overlap the first cold proof with the data lookup. Once a context
     * exists, require repeat traffic before issuing a speculative query. */
    struct key_job *match=NULL,*victim=NULL;
    for (size_t i=0;i<sizeof(jobs)/sizeof(*jobs);i++) {
        struct key_job *job=&jobs[i];
        if (job->last && revision==job->revision && !strcmp(url,job->url) &&
            !strcmp(profile,job->profile) && !strcmp(dot+1,job->tld)) {
            match=job;
            break;
        }
        if (job->until>now || job->again>now) continue;
        if (!victim || job->last<victim->last) victim=job;
    }
    if (!match && victim) {
        *victim=(struct key_job){.revision=revision,.last=now,.hits=1};
        strcpy(victim->url,url); strcpy(victim->profile,profile);
        strcpy(victim->tld,dot+1);
        match=victim;
    } else if (match) {
        if (now>match->last && now-match->last>=60000) match->hits=0;
        match->last=now;
        if (match->hits<255) match->hits++;
    }
    if (match && (cold || match->hits>=2) && match->again<=now && until>now) {
        match->until=until;
        match->again=now+60000;
        pthread_cond_signal(&available);
    }
    pthread_mutex_unlock(&health_lock);
}

static int prime(struct configuration *root,struct upstream *server,const char *profile,
                 uint64_t revision,const char *tld,uint64_t until) {
    uint8_t query[512],answer[DNS_MAX_PACKET];
    size_t n=dns_make_question(query,*tld ? tld : "x",48,1);
    if (!*tld) { query[12]=0; dns_put16(query+13,48); dns_put16(query+15,1); n=17; }
    struct validation_info info={0};
    size_t len;
    return validate_exchange(root,server,profile,revision,query,n,answer,&len,until,&info,true);
}

static void *verify_loop(void *arg) {
    struct configuration *root=arg;
    dns_set_cancel_fd(cancel_pair[0]);
    const char *names[]={"","arpa","in-addr.arpa","ip6.arpa","com","ru","net"};
    uint64_t next=0;
    bool startup=true;
    while (!stopping) {
        if (dns_now_ms()>=next) {
            next=dns_now_ms()+300000;
            struct upstream server;
            if (root->dnssec_mode==PROFILE_VALIDATE && root->upstream_count && !root->gateway_mode &&
                !upstream_init(&server,root->upstreams[0].url)) {
                if (!profile_local_server(&server)) {
                    for (size_t i=0;i<(startup ? sizeof(names)/sizeof(*names) : 1u) && !stopping;i++)
                        if (prime(root,&server,"",0,names[i],dns_now_ms()+2000)) break;
                    startup=false;
                }
                upstream_free(&server);
            }
        }
        struct key_job job={0};
        pthread_mutex_lock(&health_lock);
        struct key_job *best=NULL;
        uint64_t at=dns_now_ms();
        for (size_t i=0;i<sizeof(jobs)/sizeof(*jobs);i++) {
            if (jobs[i].until<=at ||
                (*jobs[i].profile && jobs[i].revision!=root->group_revision)) continue;
            if (!best || jobs[i].hits>best->hits) best=&jobs[i];
        }
        if (best) { job=*best; best->until=0; }
        if (!job.until && !stopping) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME,&ts);
            uint64_t now=dns_now_ms();
            if (now<next) {
                ts.tv_sec+=(next-now+999)/1000;
                pthread_cond_timedwait(&available,&health_lock,&ts);
            }
        }
        pthread_mutex_unlock(&health_lock);
        struct upstream server;
        if (job.until>dns_now_ms() && !stopping && !group_upstream_init(&server,job.url)) {
            prime(root,&server,job.profile,job.revision,job.tld,job.until);
            upstream_free(&server);
        }
    }
    return NULL;
}

int dnssec_start(struct configuration *root) {
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,cancel_pair)) return -1;
    pthread_attr_t attr;
    if (!pthread_attr_init(&attr)) {
        /* prime() keeps a full DNS packet on the validator's stack. */
        if (!pthread_attr_setstacksize(&attr,512*1024))
            running=!pthread_create(&verifier,&attr,verify_loop,root);
        pthread_attr_destroy(&attr);
    }
    if (!running) { close(cancel_pair[0]); close(cancel_pair[1]); return -1; }
    return 0;
}

void dnssec_stop(void) {
    if (!running) return;
    pthread_mutex_lock(&health_lock);
    pthread_cond_signal(&available);
    pthread_mutex_unlock(&health_lock);
    shutdown(cancel_pair[1],SHUT_WR);
    pthread_join(verifier,NULL);
    close(cancel_pair[0]); close(cancel_pair[1]);
    running=false;
}
