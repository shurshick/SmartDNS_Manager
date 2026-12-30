/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

static void late_row(void *array,const char *url,uint16_t type,const struct late_stats *s) {
    struct json_object *row=json_object_new_object(),*bins=json_object_new_array();
    json_string(row,"server",url);
    json_number(row,"type",type);
    json_number(row,"observed",s->observed);
    json_number(row,"late",s->late);
    json_number(row,"estimated",s->estimated);
    json_number(row,"reserve_ms",late_window(s,dns_now_ms()));
    for (unsigned i=0;i<6;i++) json_object_array_add(bins,json_object_new_int64(s->bins[i]));
    json_object_object_add(row,"bins",bins);
    json_object_array_add(array,row);
}

int socket_io(int fd,uint8_t *data,size_t length,bool write) {
    while (length) {
        ssize_t n=write ? send(fd,data,length,MSG_NOSIGNAL) : recv(fd,data,length,0);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        data+=n; length-=(size_t)n;
    }
    return 0;
}

static int send_block(int fd,const char *data,size_t size) {
    return socket_io(fd,(uint8_t *)data,size,true);
}

int control_listen(const char *config, char path[108]) {
    if (strlen(config)+5>=108) return -1;
    snprintf(path,108,"%s.sock",config);
    struct sockaddr_un addr={0};
    addr.sun_family=AF_UNIX;
    strcpy(addr.sun_path,path);
    struct stat info;
    if (!lstat(path,&info)) {
        if (!S_ISSOCK(info.st_mode)) return -1;
        int probe=socket(AF_UNIX,SOCK_STREAM,0);
        if (probe<0) return -1;
        int active=connect(probe,(struct sockaddr *)&addr,sizeof(addr));
        int error=errno; close(probe);
        if (!active || (error!=ECONNREFUSED && error!=ENOENT)) return -1;
        if (unlink(path)) return -1;
    }
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if (fd<0) return -1;
    if (bind(fd,(struct sockaddr *)&addr,sizeof(addr)) ||
        chmod(path,0600) || listen(fd,8)) {
        close(fd); return -1;
    }
    return fd;
}
/* Control requests are serialized by the core IPC loop. */
static struct { uint64_t count,wait_us,hold_us; } journal_locks[3];

static struct journal_view *pin_journal(struct telemetry *t,int kind,size_t offset,size_t limit) {
    uint64_t before=clock_us(CLOCK_MONOTONIC);
    pthread_mutex_lock(&telemetry_lock);
    uint64_t acquired=clock_us(CLOCK_MONOTONIC);
    struct journal_view *v=telemetry_pin(t,offset,limit);
    uint64_t held=clock_us(CLOCK_MONOTONIC)-acquired;
    pthread_mutex_unlock(&telemetry_lock);
    journal_locks[kind].count++;
    if (held>journal_locks[kind].hold_us) journal_locks[kind].hold_us=held;
    if (acquired-before>journal_locks[kind].wait_us) journal_locks[kind].wait_us=acquired-before;
    return v;
}

static size_t query_parameter(const char *url,const char *name,char *out,size_t capacity) {
    const char *start=strchr(url,'?');
    out[0]=0;
    if (!start) return 0;
    size_t n=strlen(name);
    while (*start) {
        start++;
        if (!strncmp(start,name,n) && start[n]=='=') {
            start+=n+1;
            size_t used=0;
            while (*start && *start!='&' && used+1<capacity) {
                unsigned c=(unsigned char)*start++;
                if (c=='%' && start[0] && start[1]) {
                    char hex[3]={start[0],start[1],0},*end;
                    unsigned long decoded=strtoul(hex,&end,16);
                    if (*end || decoded==0) break;
                    c=(unsigned)decoded; start+=2;
                } else if (c=='+') c=' ';
                out[used++]=(char)c;
            }
            out[used]=0; return used;
        }
        start=strchr(start,'&');
        if (!start) break;
    }
    return 0;
}
struct process_sample sample_process(pid_t pid, struct process_clock *previous) {
    struct process_sample sample={.percent=-1};
    if (pid<=0) return sample;
    char path[64];
    snprintf(path,sizeof(path),"/proc/%ld/status",(long)pid);
    FILE *file=fopen(path,"r");
    if (file) {
        char line[256]; unsigned long long value;
        while (fgets(line,sizeof(line),file)) {
            if (sscanf(line,"VmRSS: %llu",&value)==1) sample.rss=value;
            else if (sscanf(line,"RssAnon: %llu",&value)==1) sample.anonymous=value;
            else if (sscanf(line,"RssFile: %llu",&value)==1) sample.file=value;
        }
        fclose(file);
    }
    clockid_t id=CLOCK_PROCESS_CPUTIME_ID;
    struct timespec cpu;
    if ((pid!=getpid() && clock_getcpuclockid(pid,&id)) || clock_gettime(id,&cpu))
        return sample;
    uint64_t now=dns_now_ms(),ns=(uint64_t)cpu.tv_sec*1000000000+(uint64_t)cpu.tv_nsec;
    if (previous->pid!=pid || ns<previous->cpu || now<previous->at) {
        *previous=(struct process_clock){now,ns,-1,pid};
    } else if (now-previous->at>=1000) {
        long cores=sysconf(_SC_NPROCESSORS_ONLN);
        double percent=(double)(ns-previous->cpu)/((now-previous->at)*10000.0*(cores>0 ? cores : 1));
        *previous=(struct process_clock){now,ns,percent>100?100:percent,pid};
    }
    sample.percent=previous->percent;
    return sample;
}
struct json_object *process_resources(void) {
    static struct process_clock previous;
    struct process_sample s=sample_process(getpid(),&previous);
    struct json_object *result=json_object_new_object();
    json_object_object_add(result,"available",json_object_new_boolean(s.rss>0));
    json_number(result,"rss_kib",s.rss); json_number(result,"anonymous_kib",s.anonymous);
    json_number(result,"file_kib",s.file);
    json_object_object_add(result,"cpu_percent",s.percent<0?NULL:json_object_new_double(s.percent));
    return result;
}
static struct json_object *append_server_health(struct json_object *servers,const char *url,const char *pool,
                                 const struct upstream_health *health) {
    struct json_object *server=json_object_new_object();
    json_string(server,"server",url);
    json_string(server,"pool",pool);
    json_string(server,"state",!health->checks ? "unknown" : health->failed ? "down" : "up");
    json_number(server,"checks",health->checks);
    json_number(server,"failures",health->failures);
    json_number(server,"successes",health->checks-health->failures);
    json_number(server,"timeouts",health->timeouts);
    json_number(server,"connect_ms",health->connect_ms);
    if (health->wire.measured) {
        json_string(server,"quic_family",health->wire.ipv6 ? "IPv6" : "IPv4");
        json_number(server,"quic_rtt_ms",health->wire.rtt_ms);
        json_number(server,"reply_a_ms",health->replies[0].mean);
        json_number(server,"reply_aaaa_ms",health->replies[1].mean);
        json_number(server,"reply_https_ms",health->replies[2].mean);
    }
    if (health->dnssec==DNSSEC_LOCAL) json_string(server,"dnssec","local");
    if (health->probe_http_version)
        json_string(server,"probe_http_version",health->probe_http_version==2 ? "HTTP/2" : "HTTP/1.1");
    json_object_object_add(server,"connected",json_object_new_boolean(health->connected &&
        time(NULL)-health->checked<90));
    json_object_object_add(server,"reused",json_object_new_boolean(health->reused));
    const char *protocol=!strncmp(url,"h3://",5) ? "doh3" : !strncmp(url,"https://",8) ? "doh" :
                         !strncmp(url,"quic://",7) ? "doq" : !strncmp(url,"tls://",6) ? "dot" :
                         !strncmp(url,"tcp://",6) ? "tcp" : "udp";
    bool encrypted=strcmp(protocol,"udp") && strcmp(protocol,"tcp");
    json_object_object_add(server,"tls_verified",json_object_new_boolean(encrypted && health->last_success!=0 && !health->certificate_error));
    json_string(server,"transport",protocol);
    json_number(server,"latency_ms",health->latency_ms);
    json_timestamp(server,"checked",health->checked);
    json_timestamp(server,"last_success",health->last_success);
    json_timestamp(server,"last_failure",health->last_failure);
    char text[512];
    if (health->probe_error.stage) {
        json_string(server,"last_probe_tls_error",tls_failure_text(&health->probe_error,text,sizeof(text)));
        json_timestamp(server,"last_probe_tls_at",health->probe_error_at);
        json_object_object_add(server,"probe_tls_failed",json_object_new_boolean(health->probe_error_active));
    }
    json_string(server,"last_error",health->tls_error.stage ? tls_failure_text(&health->tls_error,text,sizeof(text)) :
                health->certificate_error ? "Ошибка сертификата TLS" :
                health->timed_out ? "Тайм-аут DNS" : health->failed ? "Ошибка обмена DNS" : "");
    json_object_array_add(servers,server);
    return server;
}
static void add_upstreams(struct json_object *result,struct configuration *c) {
    struct json_object *servers=json_object_new_array();
    json_object_object_add(result,"upstreams",servers);
    struct server_sample {
        struct upstream_health health;
        const char *url,*pool,*preferred;
        char *group_url;
        bool gateway,protected_profile;
    };
    pthread_mutex_lock(&health_lock);
    size_t capacity=c->upstream_count+c->fallback_count+c->gateway_count+c->group_server_count;
    struct server_sample *samples=calloc(capacity,sizeof(*samples));
    size_t used=0;
    bool ok=samples || !capacity;
    for (unsigned pool=0;ok && pool<3;pool++) {
        if (pool<2 && c->gateway_mode && !c->gateway_fallback) continue;
        struct upstream *list=pool==2 ? c->gateways : pool ? c->fallbacks : c->upstreams;
        size_t count=pool==2 ? (c->gateway_mode ? c->gateway_count : 0) : pool ? c->fallback_count : c->upstream_count;
        for (size_t i=0;i<count;i++) {
            struct server_sample *sample=&samples[used++];
            sample->url=list[i].url;
            sample->health=list[i].health;
            sample->pool=pool==1 ? "reserve" : "primary";
            sample->gateway=pool==2;
            sample->protected_profile=pool!=2 && c->dnssec_mode==PROFILE_VALIDATE;
            if (pool_prefers_fast(c,pool) && i==c->choices[pool].index && !list[i].health.failed)
                sample->preferred=c->choices[pool].reason ? c->choices[pool].reason : "order";
        }
    }
    /* A group reload can replace its URL strings after we release the lock. */
    for (size_t i=0;ok && i<c->group_server_count;i++) {
        struct server_sample *sample=&samples[used++];
        sample->group_url=strdup(c->group_servers[i].url);
        sample->url=sample->group_url;
        sample->health=c->group_servers[i].status;
        sample->pool="group";
        sample->protected_profile=c->group_servers[i].validated_profile && !c->group_servers[i].public_only;
        ok=sample->url!=NULL;
    }
    pthread_mutex_unlock(&health_lock);
    if (!ok) json_string(result,"error","Insufficient memory for server status");
    for (size_t i=0;i<used;i++) {
        struct server_sample *sample=&samples[i];
        if (ok) {
            struct json_object *row=append_server_health(servers,sample->url,sample->pool,&sample->health);
            if (sample->protected_profile && !json_object_object_get(row,"dnssec"))
                json_string(row,"dnssec","local_validation");
            if (sample->gateway) json_object_object_add(row,"gateway",json_object_new_boolean(true));
            if (sample->preferred) json_string(row,"preferred_reason",sample->preferred);
        }
        free(sample->group_url);
    }
    free(samples);
}
struct download {
    struct journal_stream *stream;
    const char *data;
    size_t remaining;
    uint64_t expires;
};

/* A slow reader must not hold up the control socket. Only the control
 * thread owns these cursors. Give each reader a bounded turn per poll. */
static bool drain_download(struct download *d,int fd) {
    for (unsigned i=0;i<8;i++) {
        if (!d->remaining) {
            d->remaining=telemetry_next_block(d->stream,&d->data);
            if (!d->remaining) return false;
        }
        ssize_t n=send(fd,d->data,d->remaining,MSG_DONTWAIT|MSG_NOSIGNAL);
        if (n<0) return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR;
        if (!n) return false;
        d->data+=n;
        d->remaining-=(size_t)n;
        d->expires=dns_now_ms()+15000;
    }
    return true;
}

static void handle_control(struct worker_pool *pool,int listener,struct configuration *c,struct configuration *inspector,
                           struct host_table *hosts,struct download *slot,struct pollfd *output) {
    int fd=accept(listener,NULL,NULL);
    if (fd<0) return;
    struct timeval timeout={1,0};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    char request[12288]; size_t size=0; char *body=NULL;
    while (size+1<sizeof(request)) {
        ssize_t n=recv(fd,request+size,sizeof(request)-size-1,0);
        if (n<=0) break;
        size+=(size_t)n; request[size]=0;
        body=strstr(request,"\r\n\r\n");
        if (body) break;
    }
    if (!body) { close(fd); return; }
    *body=0; body+=4;
    size_t content_length=0;
    char *length_header=strstr(request,"\r\nContent-Length:");
    if (!length_header) length_header=strstr(request,"\r\ncontent-length:");
    if (length_header) {
        char *end;
        unsigned long parsed=strtoul(strchr(length_header,':')+1,&end,10);
        if (parsed>2048 || (*end && *end!='\r')) { close(fd); return; }
        content_length=(size_t)parsed;
    }
    size_t offset=(size_t)(body-request);
    if (offset+content_length>=sizeof(request) ||
        (size<offset+content_length && socket_io(fd,(uint8_t *)request+size,
                                               offset+content_length-size,false))) {
        close(fd); return;
    }
    body[content_length]=0;
    char method[8],target[2048];
    if (sscanf(request,"%7s %2047s",method,target)!=2) { close(fd); return; }
    struct json_object *result=NULL;
    int status=200;
    char *journal_body=NULL;
    struct journal_view *download=NULL;
    bool journal_export=!strcmp(method,"GET") && !strcmp(target,"/journal");
    if (!strcmp(method,"GET") && !strcmp(target,"/watchdog")) {
        result=json_object_new_object();
        pthread_mutex_lock(&health_lock);
        const char *state=watchdog_state(c,dns_now_ms());
        pthread_mutex_unlock(&health_lock);
        json_string(result,"state",state);
        json_object_object_add(result,"stock_allowed",json_object_new_boolean(!c->gateway_mode || c->gateway_fallback));
    } else if (journal_export) {
        if (!slot) { close(fd); return; }
        download=pin_journal(c->telemetry,2,0,SIZE_MAX);
        if (!download) { close(fd); return; }
    } else if (!strcmp(method,"GET") && (!strncmp(target,"/journal-page?",14) || !strncmp(target,"/runtime?",9) || !strcmp(target,"/runtime") ||
                                 !strncmp(target,"/snapshot?",10) || !strcmp(target,"/snapshot"))) {
        char limit[16],offset_text[16],search[256],path[64],summary[8];
        query_parameter(target,"limit",limit,sizeof(limit));
        query_parameter(target,"offset",offset_text,sizeof(offset_text));
        query_parameter(target,"q",search,sizeof(search));
        query_parameter(target,"path",path,sizeof(path));
        query_parameter(target,"summary",summary,sizeof(summary));
        int count=*limit ? atoi(limit) : 50;
        if (count<=0 || count>100) count=50;
        if (!strcmp(summary,"1")) count=0;
        int skip=atoi(offset_text); if (skip<0) skip=0;
        if (!strncmp(target,"/journal-page?",14)) {
            bool filtered=*search || *path;
            struct journal_view *v=pin_journal(c->telemetry,filtered ? 1 : 0,
                                               filtered ? 0 : (size_t)skip,filtered ? SIZE_MAX : (size_t)count);
            if (v) journal_body=telemetry_journal_page(v,count,skip,search,path);
            telemetry_unpin(v);
        } else {
            pthread_mutex_lock(&telemetry_lock);
            result=telemetry_snapshot(c->telemetry,count,skip,search,path);
            pthread_mutex_unlock(&telemetry_lock);
            json_string(result,"profile",c->gateway_mode ? "gateway" : "normal");
            validation_stats(result);
            if (quic_diagnostics()) {
                struct json_object *history=json_object_new_array();
                quic_history(late_row,history);
                json_object_object_add(result,"quic_late_history",history);
                json_number(result,"quic_observed",atomic_load(&quic_counters.observed));
                json_number(result,"quic_late",atomic_load(&quic_counters.late));
                json_number(result,"quic_last_lag_ms",atomic_load(&quic_counters.last_lag_ms));
                json_number(result,"quic_retransmits",atomic_load(&quic_counters.retransmits));
            }
            json_object_object_add(result,"gateway_local",json_object_new_boolean(c->gateway_local));
            json_object_object_add(result,"gateway_fallback",json_object_new_boolean(c->gateway_fallback));
            json_timestamp(result,"now",time(NULL));
            struct json_object *resources=process_resources();
            json_number(result,"rss_kib",json_object_get_int64(json_object_object_get(resources,"rss_kib")));
            json_object_object_add(result,"dns_resources",resources);
            pthread_mutex_lock(&cache_lock);
            json_number(result,"cache_entries",c->cache.used);
            json_number(result,"refusal_hits",c->cache.refusal_hits);
                json_number(result,"cache_fresh",c->cache.fresh);
            json_number(result,"cache_stale",c->cache.stale);
            json_number(result,"cache_misses",c->cache.misses);
            json_number(result,"cache_expired",c->cache.expired);
            json_number(result,"cache_evicted",c->cache.evicted);
            json_number(result,"cache_prefetch",c->cache.prefetch);
            json_number(result,"cache_prefetch_saved",c->cache.prefetch_saved);
            json_number(result,"cache_prefetch_used",c->cache.prefetch_used);
            json_number(result,"cache_prefetch_unused",c->cache.prefetch_unused);
            json_number(result,"cache_prefetch_failed",c->cache.prefetch_failed);
            json_number(result,"cache_prefetch_pending",c->cache.prefetch_saved-c->cache.prefetch_used-c->cache.prefetch_unused);
            json_number(result,"cache_refreshes",c->cache.refreshes);
            json_number(result,"cache_updated",c->cache.updated);
            json_number(result,"cache_failed",c->cache.failed);
            json_number(result,"cache_active",c->cache.active);
            json_number(result,"cache_eligible",c->cache.eligible);
            json_number(result,"cache_with_ecs",c->cache.with_ecs);
            json_number(result,"cache_with_padding",c->cache.with_padding);
            json_number(result,"cache_recurrent",c->cache.recurrent);
            json_number(result,"cache_skip_policy",c->cache.skip_policy);
            json_number(result,"cache_skip_flags",c->cache.skip_flags);
            json_number(result,"cache_skip_edns",c->cache.skip_edns);
            json_number(result,"cache_skip_answer",c->cache.skip_answer);
            json_number(result,"cache_skip_ttl",c->cache.skip_ttl);
            json_number(result,"cache_skip_cold",c->cache.skip_cold);
            json_number(result,"cache_bytes",c->cache.bytes);
            json_number(result,"cache_budget_bytes",c->cache.budget);
            pthread_mutex_unlock(&cache_lock);
            J *locks=json_object_new_object();
            const char *names[]={"page","search","export"};
            for (int i=0;i<3;i++) {
                J *row=json_object_new_object();
                json_number(row,"count",journal_locks[i].count);
                json_number(row,"max_wait_us",journal_locks[i].wait_us);
                json_number(row,"max_hold_us",journal_locks[i].hold_us);
                json_object_object_add(locks,names[i],row);
            }
            json_object_object_add(result,"journal_locks",locks);
            pool_snapshot(pool,result);
            network_snapshot(result);
            add_upstreams(result,c);
        }
    } else if (!strcmp(method,"GET") && !strcmp(target,"/upstreams")) {
        result=json_object_new_object();
        add_upstreams(result,c);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/ai-profiles")) {
        result=json_object_new_object();
        pthread_rwlock_rdlock(&hosts_lock);
        struct dns_ai_profiles profiles = hosts->ai_profiles;
        json_number(result,"profiles",profiles.legacy);
        json_number(result,"profiles_grok",profiles.grok);
        json_number(result,"profiles_openrouter",profiles.openrouter);
        json_number(result,"profiles_mixed",profiles.mixed);
        struct json_object *errors = json_object_new_object();
        struct json_object *failed = json_object_new_object();
        J *statistics=json_object_new_object();
        pthread_mutex_lock(&cache_lock);
        uint64_t now = dns_now_ms();
        for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
            if (!dns_ai_profiles_have(profiles, i) || !hosts->ai_routes[i]) continue;
            char key[12];
            snprintf(key, sizeof(key), "%u", i);
            json_string(result,key,hosts->ai_routes[i]);
            if (hosts->ai_service_failed[i]) json_object_object_add(failed,key,json_object_new_boolean(true));
            struct ai_profile_state *profile=ai_states[i];
            const struct ai_stats *s=&profile->stats;
            J *stats=json_object_new_object(),*ready=json_object_new_array();
            struct ai_interval clients=ai_client_totals(&s->quality,now);
            json_number(stats,"client_exchanges",clients.exchanges);
            json_number(stats,"client_timeouts",clients.timeouts);
            json_number(stats,"transport",s->transport);
            json_number(stats,"timeouts",s->timeouts);
            json_number(stats,"refused",s->refused);
            json_number(stats,"servfail",s->servfail);
            json_number(stats,"protected_dns",s->protected_dns);
            json_number(stats,"service",s->service);
            json_number(stats,"standby",s->standby);
            json_number(stats,"stale",s->stale);
            json_number(stats,"exhausted",s->exhausted);
            json_number(stats,"skipped",s->skipped);
            json_number(stats,"queue_expired",s->queue_expired);
            bool slow=ai_slow_transport(&profile->circuit.recent,now);
            m_flag(stats,"slow_transport",slow);
            m_flag(stats,"unstable",slow || ai_unstable(&profile->circuit.recent,now) ||
                   ai_blocked(&profile->circuit.primary,now));
            if (profile->circuit.primary.until>now)
                json_number(stats,"pause_seconds",(profile->circuit.primary.until-now+999)/1000);
            if (s->wake_ms && now-s->wake_ms<=60000) json_number(stats,"wake_ms",s->wake_ms);
            for (unsigned j=0;j<AI_STANDBYS;j++)
                if (hosts->ai_standby[i][j] && hosts->ai_standby_until[i][j]>time(NULL) &&
                    !ai_blocked(&profile->circuit.reserve[j],now))
                    json_object_array_add(ready,json_object_new_string(hosts->ai_standby[i][j]));
            m_add(stats,"available",ready);
            m_add(statistics,key,stats);
            const struct ai_failures *f = profile->failure;
            if (!f) continue;
            if (now - f->times[2] > 60000) {
                free(profile->failure);
                profile->failure=NULL;
            } else if (ai_recent_failures(f, now)) {
                struct json_object *sample = json_object_new_object();
                json_string(sample, "name", f->name);
                json_number(sample, "type", f->type);
                json_number(sample, "at_ms", f->times[2]);
                json_object_object_add(errors, key, sample);
            }
        }
        pthread_mutex_unlock(&cache_lock);
        json_object_object_add(result, "errors", errors);
        json_object_object_add(result, "service_failed", failed);
        m_add(result,"statistics",statistics);
        pthread_rwlock_unlock(&hosts_lock);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/counters")) {
        /* LuCI needs six numbers, not the journal and the full 24-hour history. */
        result=json_object_new_object();
        pthread_mutex_lock(&telemetry_lock);
        telemetry_counters(c->telemetry,result);
        pthread_mutex_unlock(&telemetry_lock);
        pthread_mutex_lock(&cache_lock);
        json_number(result,"cache_entries",c->cache.used);
        pthread_mutex_unlock(&cache_lock);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/ping")) {
        result=json_object_new_object();
        json_object_object_add(result,"running",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/ai-health")) {
        J *state = read_ai_state(c->settings->hosts);
        if (json_object_is_type(state,json_type_object)) {
            pthread_rwlock_wrlock(&hosts_lock);
            apply_ai_state(hosts,state,false);
            pthread_rwlock_unlock(&hosts_lock);
        } else status=503;
        if (state) json_object_put(state);
        result=json_object_new_object();
    } else if (!strcmp(method,"POST") && !strcmp(target,"/ai-routes")) {
        atomic_store(&routing,true);
        result=json_object_new_object();
    } else if (!strcmp(method,"POST") && !strcmp(target,"/reload")) {
        atomic_store(&reloading,true);
        result=json_object_new_object();
        json_object_object_add(result,"requested",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/explain")) {
        struct json_object *payload=json_tokener_parse(body);
        struct json_object *domain=NULL,*type=NULL;
        if (!payload || !json_object_is_type(payload,json_type_object) ||
            !json_object_object_get_ex(payload,"domain",&domain) ||
            !json_object_is_type(domain,json_type_string) ||
            !json_object_object_get_ex(payload,"type",&type) ||
            !json_object_is_type(type,json_type_string)) status=400;
        uint8_t query[512];
        uint8_t *answer=NULL;
        size_t query_size=0,answer_size=0;
        if (status==200) {
            const char *name=json_object_get_string(domain),*record=json_object_get_string(type);
            unsigned code=!strcmp(record,"A") ? 1 : !strcmp(record,"AAAA") ? 28 :
                          !strcmp(record,"HTTPS") ? 65 : !strcmp(record,"SVCB") ? 64 : 0;
            if (code && strchr(name,'.'))
                query_size=dns_make_question(query,name,(uint16_t)code,0);
            if (!query_size) status=400;
            else answer=malloc(DNS_MAX_PACKET);
            if (!answer && status==200) status=500;
        }
        if (status==200) {
            struct timespec start,end;
            clock_gettime(CLOCK_MONOTONIC,&start);
            if (resolve(inspector,hosts,query,query_size,answer,DNS_MAX_PACKET,&answer_size,
                        dns_now_ms(),0,NULL,true,NULL)) {
                memcpy(answer,query,query_size);
                dns_put16(answer+2,0x8182); answer_size=query_size;
            }
            clock_gettime(CLOCK_MONOTONIC,&end);
            double elapsed=(end.tv_sec-start.tv_sec)*1000.0+(end.tv_nsec-start.tv_nsec)/1000000.0;
            result=telemetry_event(query,query_size,answer,answer_size,inspector->last_path,inspector->last_rule,
                inspector->last_source,inspector->last_group,inspector->last_upstream,"",true,elapsed);
            decorate_event(result,inspector);
            pthread_mutex_lock(&telemetry_lock);
            telemetry_record(c->telemetry,result);
            if (result) {
                struct json_object *copy=NULL;
                if (!json_object_deep_copy(result,&copy,NULL)) {
                    json_object_put(result); result=copy;
                } else { json_object_put(result); result=NULL; }
            }
            pthread_mutex_unlock(&telemetry_lock);
            if (result) {
                json_string(result,"profile",c->gateway_mode ? "gateway" : "normal");
                json_object_object_add(result,"gateway_local",json_object_new_boolean(c->gateway_local));
            }
        }
        if (payload) json_object_put(payload);
        free(answer);
        if (!result) { result=json_object_new_object(); json_string(result,"error","invalid diagnostic request"); }
    } else if (!strcmp(method,"POST") && !strcmp(target,"/cache")) {
        pthread_mutex_lock(&cache_lock);
        delegation_clear(); cache_clear(&c->cache); c->generation++;
        pthread_mutex_unlock(&cache_lock);
        result=json_object_new_object();
        json_object_object_add(result,"ok",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/journal")) {
        struct json_object *payload=json_tokener_parse(body);
        pthread_mutex_lock(&telemetry_lock);
        if (!payload || !json_object_is_type(payload,json_type_object)) status=400;
        else {
            struct json_object *enabled=NULL,*capacity=NULL;
            bool set_enabled=json_object_object_get_ex(payload,"enabled",&enabled);
            bool resize=json_object_object_get_ex(payload,"capacity",&capacity);
            if ((set_enabled && !json_object_is_type(enabled,json_type_boolean)) ||
                (resize && !telemetry_valid_capacity(capacity))) status=400;
            else if (resize && !telemetry_resize(c->telemetry,json_object_get_int(capacity))) status=500;
            else if (set_enabled) {
                c->telemetry->logging=json_object_get_boolean(enabled);
                if (!c->telemetry->logging) telemetry_forget_names(c->telemetry);
            }
            if (status==200 && json_object_get_boolean(json_object_object_get(payload,"clear")))
                telemetry_clear(c->telemetry);
        }
        pthread_mutex_unlock(&telemetry_lock);
        if (payload) json_object_put(payload);
        result=json_object_new_object();
        json_object_object_add(result,"ok",json_object_new_boolean(status==200));
    } else { status=404; result=json_object_new_object(); json_string(result,"error","unsupported endpoint"); }
    if (!result && !journal_body && !download) { close(fd); return; }
    const char *text=result ? json_object_to_json_string_ext(result,JSON_C_TO_STRING_PLAIN) : journal_body;
    size_t length=download ? telemetry_export_size(download) : strlen(text);
    char header[256];
    int n=snprintf(header,sizeof(header),"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n",
        status,status==200 ? "OK" : "Error",length);
    if (n>0 && n<(int)sizeof(header) && !send_block(fd,header,(size_t)n)) {
        if (download) {
            struct journal_stream *stream=calloc(1,sizeof(*stream));
            if (stream) {
                stream->view=download;
                *slot=(struct download){.stream=stream,.expires=dns_now_ms()+15000};
                *output=(struct pollfd){fd,POLLOUT,0};
                return;
            }
        } else send_block(fd,text,length);
    }
    telemetry_unpin(download);
    free(journal_body);
    json_object_put(result);
    close(fd);
}

void *control_run(void *opaque) {
    struct control_context *context=opaque;
    struct download slots[JOURNAL_DOWNLOADS]={0};
    struct pollfd ready[JOURNAL_DOWNLOADS+1]={{context->listener,POLLIN,0}};
    for (size_t i=1;i<=JOURNAL_DOWNLOADS;i++) ready[i].fd=-1;
    for (;;) {
        bool stop=stopping;
        int count=stop ? 0 : poll(ready,JOURNAL_DOWNLOADS+1,100);
        size_t free_slot=JOURNAL_DOWNLOADS;
        for (size_t i=0;i<JOURNAL_DOWNLOADS;i++) {
            struct download *d=&slots[i];
            struct pollfd *p=&ready[i+1];
            if (d->stream && (stop || dns_now_ms()>=d->expires ||
                (count>0 && p->revents && !drain_download(d,p->fd)))) {
                close(p->fd);
                p->fd=-1;
                telemetry_unpin(d->stream->view);
                free(d->stream);
                d->stream=NULL;
            }
            if (!d->stream) free_slot=i;
        }
        if (stop) break;
        if (count>0 && (ready[0].revents&POLLIN))
            handle_control(context->pool,context->listener,context->config,context->inspector,context->hosts,
                           free_slot<JOURNAL_DOWNLOADS ? &slots[free_slot] : NULL,
                           free_slot<JOURNAL_DOWNLOADS ? &ready[free_slot+1] : NULL);
    }
    return NULL;
}
