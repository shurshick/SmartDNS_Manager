/* SPDX-License-Identifier: MIT */
#include "telemetry.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

bool ai_recent_failures(const struct ai_failures *f, uint64_t now) {
    return f && f->times[0] && f->times[2] - f->times[0] <= 60000 &&
           now - f->times[2] <= 60000;
}

void ai_note_reply(struct ai_failures **slot, const struct dns_question *q, int rcode, uint64_t now) {
    if (q->class_id != 1 || (q->type != 1 && q->type != 28 && q->type != 64 && q->type != 65))
        return;
    struct ai_failures *f = *slot;
    if (rcode != -1 && rcode != 2 && rcode != 5) {
        if (f && (now - f->times[2] > 60000 ||
                  (q->type == f->type && !strcmp(q->name, f->name)))) {
            free(f);
            *slot = NULL;
        }
        return;
    }
    if (strpbrk(q->name, "*:/") || !*q->name) return;
    if (!f && !(f = *slot = calloc(1, sizeof(*f)))) return;
    /* Only escalate a specific sample after repeated failures of that
     * question. Profile-wide transport failures have their own wake signal. */
    if (q->type!=f->type || strcmp(q->name,f->name))
        memset(f->times,0,sizeof(f->times));
    f->times[0] = f->times[1];
    f->times[1] = f->times[2];
    f->times[2] = now;
    snprintf(f->name, sizeof(f->name), "%s", q->name);
    f->type = q->type;
}

void json_string(struct json_object *o, const char *key, const char *value) {
    json_object_object_add(o,key,json_object_new_string(value ? value : ""));
}
void json_number(struct json_object *o, const char *key, int64_t value) {
    json_object_object_add(o,key,json_object_new_int64(value));
}
void json_timestamp(struct json_object *o, const char *key, time_t value) {
    if (!value) { json_string(o,key,"0001-01-01T00:00:00Z"); return; }
    struct tm tm;
    char text[32];
    if (!gmtime_r(&value,&tm) || !strftime(text,sizeof(text),"%Y-%m-%dT%H:%M:%SZ",&tm)) text[0]=0;
    json_string(o,key,text);
}
static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts)!=0) return UINT64_MAX;
    return (uint64_t)ts.tv_sec*1000 + ts.tv_nsec/1000000;
}

void telemetry_init(struct telemetry *t) {
    memset(t,0,sizeof(*t));
    t->started=time(NULL);
    t->started_monotonic_ms=monotonic_ms();
    t->capacity=DNS_JOURNAL_CAPACITY;
    atomic_init(&t->logging,false);
}
struct journal_entry {
    uint32_t path, search, wire, wire_size;
    atomic_uint refs;
    bool diagnostic,packed;
    char domain[];
};
static void release_entry(struct journal_entry *e) {
    if (e && atomic_fetch_sub_explicit(&e->refs,1,memory_order_acq_rel)==1) free(e);
}

static void release_journal(struct telemetry *t) {
    if (t->events)
        for (size_t i=0;i<t->capacity;i++) release_entry(t->events[i]);
    free(t->events);
    t->events=NULL;
    t->next=t->used=0;
}
void telemetry_clear(struct telemetry *t) {
    release_journal(t);
    telemetry_forget_names(t);
}
bool telemetry_valid_capacity(struct json_object *value) {
    if (!json_object_is_type(value,json_type_int)) return false;
    int64_t n=json_object_get_int64(value);
    return n==1024 || n==2048 || n==4096;
}

/* Called under the journal lock, or before workers start. Move only pointers. */
bool telemetry_resize(struct telemetry *t,size_t capacity) {
    if (t->capacity==capacity) return true;
    if (t->events) {
        struct journal_entry **slots=calloc(capacity,sizeof(*slots));
        if (!slots) return false;
        size_t keep=t->used<capacity ? t->used : capacity;
        size_t first=(t->next+t->capacity-keep)%t->capacity;
        for (size_t i=0;i<keep;i++) {
            size_t pos=(first+i)%t->capacity;
            slots[i]=t->events[pos];
            t->events[pos]=NULL;
        }
        release_journal(t);
        t->events=slots;
        t->used=keep;
        t->next=keep%capacity;
    }
    t->capacity=capacity;
    return true;
}
static const char *path_names[]={"hosts","cache","upstream","fallback","gateway","gateway_fallback","ntp","group","private_ptr","truncated_query","local_ddr","local_zone","client_query"};
static const char *type_names[]={"A","AAAA","PTR","HTTPS","SVCB","MX","CNAME","NS","SOA",
    "TXT","SRV","DS","DNSKEY","RRSIG","CAA","ANY","OPT","OTHER"};
static const uint16_t type_numbers[]={1,28,12,65,64,15,5,2,6,16,33,43,48,46,257,255,41};
static const char *type_name(uint16_t type) {
    for (size_t i=0;i<sizeof(type_numbers)/sizeof(type_numbers[0]);i++)
        if (type_numbers[i]==type) return type_names[i];
    return "OTHER";
}
static const char *const reply_names[]={"NOERROR","FORMERR","SERVFAIL","NXDOMAIN","NOTIMP","REFUSED","OTHER"};

/* RD=0 refusal is an explicit reply to a non-recursive request.
 * Do not infer malformed input from a name or an unfamiliar RR type. */
static bool client_reply(const struct dns_question *q,const uint8_t *query,unsigned code) {
    return (query[2]&2) || q->class_id!=1 || !q->type || q->type==41 || q->type==65535 ||
           (code==5 && !(query[2]&1));
}

struct json_object *telemetry_event(const uint8_t *query,size_t query_size,
    const uint8_t *answer,size_t size,const char *path,const char *rule,
    const char *source,const char *group,const char *upstream,
    const char *peer,bool diagnostic,double milliseconds) {
    struct dns_question q;
    if (dns_question(query,query_size,&q)) return NULL;
    struct json_object *event=json_object_new_object();
    if (!event) return NULL;
    json_timestamp(event,"time",time(NULL));
    json_string(event,"domain",q.name); json_string(event,"type",type_name(q.type));
    json_string(event,"path",path); json_string(event,"rule",rule);
    json_string(event,"source",source); json_string(event,"group",group);
    json_string(event,"upstream",upstream); json_string(event,"peer",peer);
    json_object_object_add(event,"diagnostic",json_object_new_boolean(diagnostic));
    json_object_object_add(event,"milliseconds",json_object_new_double(milliseconds));
    unsigned code=size>=12 ? dns_u16(answer+2)&15 : 2;
    if (code==1 || code==2 || code==5) {
        json_number(event,"qtype",q.type);
        json_number(event,"qclass",q.class_id);
        if (!strcmp(path,"client_query"))
            json_string(event,"client_reason",code==5 ? "class" :
                (!q.type || q.type==41 || q.type==65535) ? "type" : "format");
        if (!strcmp(path,"client_query") || client_reply(&q,query,code))
            json_object_object_add(event,"client_reply",json_object_new_boolean(true));
    }
    unsigned ede=(query[3]&16) ? 0 : dns_validation_ede(answer,size);
    if (ede) json_number(event,"dnssec_ede",ede);
    if (!(query[2]&1) || code==1 || code==2 || code==5)
        json_object_object_add(event,"rd",json_object_new_boolean((query[2]&1)!=0));
    if (q.type==12 && code==2) {
        /* Retain the proxy's request shape, never EDNS option payloads. */
        json_number(event,"ptr_flags",dns_u16(query+2));
        if (dns_u16(query+10) && query_size>=q.end+11 && !query[q.end] && dns_u16(query+q.end+1)==41) {
            json_number(event,"ptr_edns_flags",dns_u16(query+q.end+7));
            json_number(event,"ptr_options_bytes",dns_u16(query+q.end+9));
            size_t pos=q.end+11;
            char codes[64]="";
            size_t used=0;
            while (query_size-pos>=4 && sizeof(codes)-used>=7) {
                unsigned code=dns_u16(query+pos),len=dns_u16(query+pos+2);
                if (len>query_size-pos-4) break;
                used+=(size_t)snprintf(codes+used,sizeof(codes)-used,"%s%u",used?",":"",code);
                pos+=4+len;
            }
            if (used) json_string(event,"ptr_option_codes",codes);
        }
    }
    json_string(event,"rcode",reply_names[code<6 ? code : 6]);
    struct json_object *answers=json_object_new_array();
    json_object_object_add(event,"answers",answers);
    struct dns_question reply;
    if (size<12 || dns_question(answer,size,&reply)) return event;
    size_t pos=reply.end;
    for (unsigned i=0;i<dns_u16(answer+6) && json_object_array_length(answers)<16;i++) {
        char name[DNS_MAX_NAME],ip[INET6_ADDRSTRLEN];
        if (dns_name(answer,size,&pos,name) || pos+10>size) break;
        unsigned type=dns_u16(answer+pos),length=dns_u16(answer+pos+8);
        pos+=10;
        if (pos+length>size) break;
        if ((type==1 && length==4) || (type==28 && length==16)) {
            if (inet_ntop(type==1 ? AF_INET : AF_INET6,answer+pos,ip,sizeof(ip)))
                json_object_array_add(answers,json_object_new_string(ip));
        } else if (type==5) {
            size_t target=pos;
            if (!dns_name(answer,size,&target,name)) {
                char cname[DNS_MAX_NAME+7];
                snprintf(cname,sizeof(cname),"CNAME %s",name);
                json_object_array_add(answers,json_object_new_string(cname));
            }
        }
        pos+=length;
    }
    return event;
}
static const char *event_string(struct json_object *event,const char *key) {
    const char *value=json_object_get_string(json_object_object_get(event,key));
    return value ? value : "";
}
static void peak_text(char *dst,size_t size,const char *src) {
    int n=snprintf(dst,size,"%s",src);
    if (n>=(int)size) {
        size_t end=size-1;
        while (end && ((unsigned char)src[end]&0xc0)==0x80) end--;
        dst[end]=0;
    }
}

static void peak_failure_add(struct error_peak *p,const char *server,const char *reason) {
    struct peak_failure item={.count=1};
    peak_text(item.server,sizeof(item.server),server);
    peak_text(item.reason,sizeof(item.reason),reason);
    size_t least=0,capacity=sizeof(p->failures)/sizeof(*p->failures);
    for (size_t i=0;i<capacity;i++) {
        struct peak_failure *f=&p->failures[i];
        if (!f->count) { *f=item; return; }
        if (!strcmp(f->server,item.server) && !strcmp(f->reason,item.reason)) {
            f->count++;
            return;
        }
        if (f->count<p->failures[least].count) least=i;
    }
    /* A rare new pair cannot displace a pair with a higher count. */
    if (p->failures[least].count>1) return;
    /* Keep surviving pairs in first-seen order for ties. */
    memmove(p->failures+least,p->failures+least+1,(capacity-least-1)*sizeof(item));
    p->failures[capacity-1]=item;
}

static void peak_attempts(struct error_peak *p,struct json_object *event) {
    const char *upstream=event_string(event,"upstream"),*fallback=event_string(event,"rcode");
    if (!*fallback) fallback=event_string(event,"normal_note");
    struct json_object *attempts=json_object_object_get(event,"attempts");
    size_t n=json_object_is_type(attempts,json_type_array) ? json_object_array_length(attempts) : 0;
    bool added=false;
    for (size_t i=0;i<n;i++) {
        struct json_object *a=json_object_array_get_idx(attempts,i);
        if (!json_object_is_type(a,json_type_object)) continue;
        const char *state=event_string(a,"state");
        if (!strcmp(state,"success") || !strcmp(state,"cancelled")) continue;
        const char *server=event_string(a,"server"),*reason=event_string(a,"error");
        if (!*reason) reason=event_string(a,"failure");
        if (!*reason) reason=state;
        if (!*reason) reason=fallback;
        if (!*reason) continue;
        peak_failure_add(p,*server ? server : upstream,reason);
        added=true;
    }
    if (!added && *fallback) peak_failure_add(p,upstream,fallback);
}

/* Client outcomes and validator attempts are different populations. All
 * updates run under telemetry_lock. No journal entry is pinned by history. */
static struct telemetry_bucket *current_bucket(struct telemetry *t) {
    time_t minute=time(NULL)/60;
    struct telemetry_bucket *b=&t->buckets[(size_t)minute%1440];
    if (b->minute!=minute) *b=(struct telemetry_bucket){.minute=minute};
    return b;
}
void telemetry_timeout(struct telemetry *t) {
    t->attempt_timeouts++;
    current_bucket(t)->timeouts++;
}

void telemetry_validation(struct telemetry *t,const char *url,const char *state,bool recovered) {
    size_t i=0;
    while (i<32 && *t->validators[i].server && strcmp(t->validators[i].server,url)) i++;
    struct validation_server *v=&t->validators[i];
    if (!*v->server) peak_text(v->server,sizeof(v->server),i==32 ? "other" : url);
    if (!strcmp(state,"secure")) v->secure++;
    else if (!strcmp(state,"insecure")) v->insecure++;
    else if (!strcmp(state,"bogus")) v->bogus++;
    else if (!strcmp(state,"expired")) v->expired++;
    else if (!strcmp(state,"transport")) v->transport++;
    else if (!strcmp(state,"deadline")) v->deadline++;
    else v->missing++;
    if (recovered) v->recovered++;
}

struct refusal_sample {
    char domain[DNS_MAX_NAME],type[12],server[128],reason[192],retry[128],result[24];
    unsigned ede,upstream_ede,count;
    time_t at;
};
struct refusal_minute {
    time_t minute;
    unsigned joined,repeats,independent;
    struct refusal_sample examples[3];
};
struct refusal_history {
    struct refusal_minute minutes[16];
    unsigned next, cursor;
    struct { char domain[DNS_MAX_NAME],type[12]; } seen[32];
};
struct recent_error {
    time_t at;
    char domain[DNS_MAX_NAME],type[12],server[128],rcode[16],reason[96];
    unsigned ede,ms;
    uint16_t qtype,qclass;
    bool client;
    char trace[192];
};
struct recent_errors { unsigned next; struct recent_error rows[12]; };
static void save_error(struct telemetry *t,struct json_object *event,const char *type,double ms,bool dnssec) {
    if (!event || !t->logging) return;
    if (!t->recent_errors) t->recent_errors=calloc(1,sizeof(*t->recent_errors));
    struct recent_errors *h=t->recent_errors;
    if (!h) return;
    struct recent_error *r=&h->rows[h->next];
    h->next=(h->next+1)%12;
    r->at=time(NULL); r->ms=(unsigned)ms;
    r->ede=json_object_get_int(json_object_object_get(event,"upstream_ede"));
    peak_text(r->domain,sizeof(r->domain),event_string(event,"domain"));
    peak_text(r->type,sizeof(r->type),type);
    peak_text(r->server,sizeof(r->server),event_string(event,"upstream"));
    peak_text(r->rcode,sizeof(r->rcode),event_string(event,"rcode"));
    struct json_object *a=json_object_object_get(event,"attempts");
    size_t n=json_object_is_type(a,json_type_array) ? json_object_array_length(a) : 0;
    r->qtype=json_object_get_int(json_object_object_get(event,"qtype"));
    r->qclass=json_object_get_int(json_object_object_get(event,"qclass"));
    r->client=json_object_get_boolean(json_object_object_get(event,"client_reply"));
    /* First two and final attempt only. No userinfo, paths or query strings. */
    size_t used=0;
    r->trace[0]=0;
    for (size_t i=0;i<n;i++) {
        if (i==2 && n>3) i=n-1;
        struct json_object *step=json_object_array_get_idx(a,i);
        const char *url=event_string(step,"server"),*host=strstr(url,"://");
        host=host ? host+3 : url;
        size_t len=strcspn(host,"/?#");
        if (memchr(host,'@',len)) { host="DNS"; len=3; }
        unsigned ede=json_object_get_int(json_object_object_get(step,"upstream_ede"));
        const char *state=event_string(step,"failure");
        if (!*state) state=event_string(step,"validation");
        char label[24];
        if (ede) { snprintf(label,sizeof(label),"EDE %u",ede); state=label; }
        if (!*state) state=event_string(step,"state");
        int printed=snprintf(r->trace+used,sizeof(r->trace)-used,"%s%.*s %.*s %u ms",
                            i==0 ? "" : i>2 ? " ... " : " > ",(int)(len>24?24:len),host,16,state,
                            (unsigned)json_object_get_int(json_object_object_get(step,"milliseconds")));
        if (printed<0 || (size_t)printed>=sizeof(r->trace)-used) break;
        used+=(size_t)printed;
    }
    const char *why=dnssec ? "DNSSEC" : event_string(event,"client_reason");
    if (json_object_get_boolean(json_object_object_get(event,"refusal_hit"))) why="DNSSEC (cache)";
    else if (n) {
        struct json_object *last=json_object_array_get_idx(a,n-1);
        const char *detail=event_string(last,"failure");
        if (!*detail) detail=event_string(last,"validation_reason");
        if (!*detail) detail=event_string(last,"error");
        if (*detail) why=detail;
    }
    peak_text(r->reason,sizeof(r->reason),why);
}
void telemetry_forget_names(struct telemetry *t) {
    free(t->recent_errors);
    t->recent_errors=NULL;
    free(t->refusals);
    t->refusals=NULL;
}

static void record_refusal(struct telemetry *t,time_t minute,struct json_object *event,
                           const char *type,bool joined) {
    if (joined) t->dnssec_joined++;
    if (event && t->logging && !t->refusals) t->refusals=calloc(1,sizeof(*t->refusals));
    struct refusal_history *h=t->refusals;
    if (!event || !t->logging || !h) {
        if (!joined) t->dnssec_unclassified++;
        return;
    }
    struct refusal_minute *p=&h->minutes[h->next];
    if (p->minute!=minute) {
        h->next=(h->next+1)%16;
        p=&h->minutes[h->next];
        memset(p,0,sizeof(*p));
        p->minute=minute;
        h->cursor=0;
    }
    if (joined) { p->joined++; return; }
    const char *domain=event_string(event,"domain");
    bool repeated=false;
    for (unsigned i=0;i<32 && i<h->cursor;i++)
        if (!strcmp(domain,h->seen[i].domain) && !strcmp(type,h->seen[i].type)) {
            repeated=true;
            break;
        }
    if (repeated) { p->repeats++; t->dnssec_repeats++; }
    else {
        p->independent++;
        unsigned slot=h->cursor++%32;
        peak_text(h->seen[slot].domain,sizeof(h->seen[slot].domain),domain);
        peak_text(h->seen[slot].type,sizeof(h->seen[slot].type),type);
    }
    struct json_object *attempts=json_object_object_get(event,"attempts");
    size_t n=json_object_is_type(attempts,json_type_array) ? json_object_array_length(attempts) : 0;
    const char *server=event_string(event,"upstream"), *reason="";
    unsigned ede=json_object_get_int(json_object_object_get(event,"dnssec_ede"));
    unsigned external=json_object_get_int(json_object_object_get(event,"upstream_ede"));
    if (json_object_get_boolean(json_object_object_get(event,"refusal_hit"))) reason="DNSSEC (cache)";
    size_t index=n;
    for (size_t i=0;i<n;i++) {
        struct json_object *a=json_object_array_get_idx(attempts,i);
        const char *state=event_string(a,"validation");
        if (strcmp(state,"expired") && strcmp(state,"bogus")) continue;
        server=event_string(a,"server");
        reason=event_string(a,"validation_reason");
        if (!*reason) reason=state;
        index=i;
        break;
    }
    for (unsigned i=0;i<3;i++) {
        struct refusal_sample *s=&p->examples[i];
        if (s->count) {
            if (strcmp(s->domain,domain) || strcmp(s->type,type) ||
                strcmp(s->server,server) || strcmp(s->reason,reason) || s->ede!=ede || s->upstream_ede!=external) continue;
            s->count++;
            return;
        }
        s->count=1; s->at=time(NULL); s->ede=ede; s->upstream_ede=external;
        peak_text(s->domain,sizeof(s->domain),domain);
        peak_text(s->type,sizeof(s->type),type);
        peak_text(s->server,sizeof(s->server),server);
        peak_text(s->reason,sizeof(s->reason),reason);
        if (index+1<n) {
            struct json_object *a=json_object_array_get_idx(attempts,index+1);
            peak_text(s->retry,sizeof(s->retry),event_string(a,"server"));
            const char *failure=event_string(a,"failure");
            peak_text(s->result,sizeof(s->result),*failure ? failure : event_string(a,"validation"));
        }
        break;
    }
}

static void validation_snapshot(const struct telemetry *t,struct json_object *out,bool details) {
    json_number(out,"servfail",t->servfail);
    json_number(out,"client_replies",t->client_replies);
    json_number(out,"servfail_other",t->servfail-t->dnssec_refusals);
    json_number(out,"dnssec_ede",t->dnssec_ede);
    json_number(out,"dnssec_coalesced",t->dnssec_joined);
    json_number(out,"dnssec_repeats",t->dnssec_repeats);
    json_number(out,"dnssec_unclassified",t->dnssec_unclassified);
    json_number(out,"dnssec_primary",t->dnssec_refusals-t->dnssec_joined-t->dnssec_repeats-t->dnssec_unclassified);
    if (!details) return;
    const struct recent_errors *errors=t->recent_errors;
    if (errors && t->logging) {
        struct json_object *list=json_object_new_array();
        json_object_object_add(out,"recent_errors",list);
        for (unsigned i=0;i<12;i++) {
            const struct recent_error *r=&errors->rows[(errors->next+11-i)%12];
            if (!r->at) break;
            struct json_object *o=json_object_new_object();
            json_timestamp(o,"at",r->at); json_number(o,"ms",r->ms);
            json_string(o,"domain",r->domain); json_string(o,"type",r->type);
            json_string(o,"server",r->server); json_string(o,"rcode",r->rcode);
            json_string(o,"reason",r->reason); json_number(o,"upstream_ede",r->ede);
            if (*r->trace) json_string(o,"trace",r->trace);
            json_number(o,"qtype",r->qtype); json_number(o,"qclass",r->qclass);
            if (r->client) json_object_object_add(o,"client_reply",json_object_new_boolean(true));
            json_object_array_add(list,o);
        }
    }
    struct json_object *servers=json_object_new_array(),*history=json_object_new_array();
    json_object_object_add(out,"dnssec_servers",servers);
    json_object_object_add(out,"dnssec_history",history);
    for (unsigned i=0;i<33 && *t->validators[i].server;i++) {
        const struct validation_server *v=&t->validators[i];
        struct json_object *o=json_object_new_object();
        json_string(o,"server",v->server);
        json_number(o,"secure",v->secure); json_number(o,"insecure",v->insecure);
        json_number(o,"bogus",v->bogus); json_number(o,"expired",v->expired);
        json_number(o,"missing",v->missing); json_number(o,"transport",v->transport);
        json_number(o,"deadline",v->deadline);
        json_number(o,"recovered",v->recovered);
        json_object_array_add(servers,o);
    }
    const struct refusal_history *h=t->refusals;
    if (!h || !t->logging) return;
    for (unsigned i=0;i<16;i++) {
        const struct refusal_minute *p=&h->minutes[(h->next+16-i)%16];
        if (!p->minute) break;
        struct json_object *o=json_object_new_object(),*examples=json_object_new_array();
        json_timestamp(o,"at",p->minute*60);
        json_number(o,"primary",p->independent); json_number(o,"coalesced",p->joined);
        json_number(o,"repeats",p->repeats);
        json_number(o,"count",p->independent+p->joined+p->repeats);
        json_object_object_add(o,"examples",examples);
        for (unsigned k=0;k<3 && p->examples[k].count;k++) {
            const struct refusal_sample *s=&p->examples[k];
            struct json_object *row=json_object_new_object();
            json_timestamp(row,"at",s->at); json_number(row,"count",s->count);
            json_string(row,"domain",s->domain); json_string(row,"type",s->type);
            json_string(row,"server",s->server); json_string(row,"reason",s->reason);
            if (s->ede) json_number(row,"ede",s->ede);
            if (s->upstream_ede) json_number(row,"upstream_ede",s->upstream_ede);
            if (*s->retry) {
                json_string(row,"retry",s->retry); json_string(row,"result",s->result);
            }
            json_object_array_add(examples,row);
        }
        json_object_array_add(history,o);
    }
}

static void count_query(struct telemetry *t,const char *path,const char *type,bool failed,bool client,bool servfail,unsigned ede,bool dnssec,double milliseconds,bool ai,
                        const char *note,bool shared,bool delayed,bool expired,bool coalesced,unsigned group,
                        struct json_object *event) {
    bool local=!strcmp(path,"hosts") || !strcmp(path,"private_ptr") || !strcmp(path,"local_ddr") || !strcmp(path,"local_zone"),cached=!strcmp(path,"cache");
    bool truncated=!strcmp(path,"truncated_query");
    bool rejected=!strcmp(path,"client_query");
    bool remote=!local && !cached && !truncated && !rejected;
    client=client || rejected;
    if (failed && (client || truncated)) {
        t->client_replies++;
        if (!truncated) save_error(t,event,type,milliseconds,false);
        failed=servfail=false;
    }
    struct telemetry_bucket *b=current_bucket(t);
    if (failed) save_error(t,event,type,milliseconds,dnssec || ede);
    if (servfail) { t->servfail++; b->servfail++; }
    if (servfail && (dnssec || ede)) {
        t->dnssec_refusals++; b->dnssec++;
        if (ede) t->dnssec_ede++;
        record_refusal(t,b->minute,event,type,coalesced);
        failed=false;
    }
    t->cache_shared+=cached && shared;
    t->cache_expired_replies+=cached && !shared && expired;
    t->cache_delayed+=cached && !shared && !expired && delayed;
    t->shared_replies+=shared;
    t->ready_cache+=cached && !shared && !delayed && !expired;
    t->total++;
    t->duration+=milliseconds;
    t->errors+=failed; t->local+=local; t->cached+=cached; t->remote+=remote;
    if (failed && !strcmp(type,"PTR")) {
        t->ptr_errors++;
        if (cached) t->cached_ptr_errors++;
    } else if (failed && ai) {
        t->ai_errors++;
        if (note && !strcmp(note,"attempted")) t->ai_attempted++;
        else if (note && !strcmp(note,"coalesced")) t->ai_coalesced++;
        else if (note && !strcmp(note,"queue_timeout")) t->ai_queued++;
        else if (note && (!strcmp(note,"endpoint_pause") || !strcmp(note,"profile_pause"))) t->ai_paused++;
    }
    t->type_a+=!strcmp(type,"A"); t->type_aaaa+=!strcmp(type,"AAAA");
    t->type_other+=strcmp(type,"A")!=0 && strcmp(type,"AAAA")!=0;
    for (size_t i=0;i<sizeof(path_names)/sizeof(*path_names);i++)
        if (!strcmp(path,path_names[i])) { t->paths[i]++; break; }
    for (size_t i=0;i<18;i++) if (!strcmp(type,type_names[i])) { t->types[i]++; break; }
    time_t minute=b->minute;
    struct error_peak *p=&t->current_peak;
    if (b->minute!=p->minute) *p=(struct error_peak){.minute=minute};
    if (failed) {
        if (coalesced) p->coalesced++;
        else {
            p->independent++;
            if (event) peak_attempts(p,event);
        }
        unsigned minimum=coalesced ? 2 : 1;
        if (group<minimum) group=minimum;
        if (group>p->max_group) p->max_group=group;
        if (!strcmp(type,"PTR")) p->ptr++;
        else if (ai) p->ai++;
    }
    b->total++; b->errors+=failed; b->local+=local; b->cache+=cached; b->remote+=remote;
    if (b->errors>=5) {
        if (failed && b->errors==5) t->peak_next=(t->peak_next+1)%16;
        p->total=b->total;
        p->errors=b->errors;
        t->peaks[t->peak_next]=*p;
    }
}
void telemetry_count_reply(struct telemetry *t,const struct dns_question *q,const char *path,
                           const uint8_t *query, const uint8_t *answer, size_t size, double milliseconds,bool ai,const char *note,bool shared,bool delayed,bool expired,bool local_refusal,
                           bool coalesced,unsigned group) {
    if (dns_service_marker(q->name)) return;
    t->sequence++;
    unsigned rcode=size>=12 ? answer[3]&15 : 2;
    bool check=rcode==2 && !(query[3]&16);
    if (!(query[2]&1)) t->rd0_replies[rcode<6 ? rcode : 6]++;
    count_query(t,path,type_name(q->type),rcode==1 || rcode==2 || rcode==5,client_reply(q,query,rcode),rcode==2,check ? dns_validation_ede(answer,size) : 0,
                check && local_refusal,milliseconds,ai,note,shared,delayed,expired,coalesced,group,NULL);
}
/* One allocation per retained row. Keep searchable strings separately so a
 * filtered page only decodes rows it actually returns. */
static char *append_string(char *dst,const char *value) {
    size_t size=strlen(value)+1;
    memcpy(dst,value,size);
    return dst+size;
}
/* Compact JSON has no raw control bytes. Use them for frequent key
 * fragments only inside the ring. Search strings remain directly readable. */
#define TOKEN(s) {s,sizeof(s)-1}
static const struct { const char *text; unsigned char len; } tokens[]={
    TOKEN(",\"domain\":"), TOKEN(",\"type\":"), TOKEN(",\"path\":"),
    TOKEN(",\"rule\":\"\",\"source\":\"\",\"group\":"), TOKEN(",\"upstream\":"),
    TOKEN(",\"peer\":"), TOKEN(",\"diagnostic\":false,\"milliseconds\":"),
    TOKEN(",\"rcode\":"), TOKEN(",\"answers\":"), TOKEN(",\"profile\":\"normal\""),
    TOKEN(",\"origin\":\"\",\"exclusion\":\"\""), TOKEN(",\"gateway_local\":true"),
    TOKEN(",\"attempts\":[{\"server\":"), TOKEN(",\"state\":\"success\",\"error\":\"\""),
    TOKEN(",\"milliseconds\":"), TOKEN(",\"validation\":"), TOKEN(",\"validation_cpu_us\":"),
    TOKEN(",\"validation_wait_ms\":"), TOKEN(",\"key_ms\":"), TOKEN(",\"key_queries\":"),
    TOKEN(",\"key_joined\":"), TOKEN(",\"validation_exchanges\":"), TOKEN(",\"validation_net_ms\":"),
    TOKEN(",\"socket_wait_ms\":"), TOKEN(",\"connect_ms\":"), TOKEN(",\"exchange_ms\":"),
    TOKEN(",\"reused\":true"), TOKEN(",\"queue_ms\":"), TOKEN(",\"cached\":true"),
    TOKEN(",\"origin\":"), TOKEN(",\"error\":")
};
#undef TOKEN
enum { COMPACT_LIMIT=2048, TOKEN_COUNT=sizeof(tokens)/sizeof(tokens[0]) };
_Static_assert(TOKEN_COUNT<32,"journal token range");

static size_t compact_wire(const char *src,size_t n,char *dst) {
    size_t used=0;
    for (size_t i=0;i<n;i++) {
        unsigned char c=src[i];
        if (c<32) return n;
        if (c==',' && n-i>3 && src[i+1]=='"') {
            for (unsigned k=0;k<TOKEN_COUNT;k++) {
                if (src[i+2]!=tokens[k].text[2] || tokens[k].len>n-i ||
                    memcmp(src+i,tokens[k].text,tokens[k].len)) continue;
                c=k+1;
                i+=tokens[k].len-1;
                break;
            }
        }
        dst[used++]=(char)c;
    }
    dst[used]=0;
    return used;
}

/* The caller reserves the original wire_size plus a terminator. */
static void copy_wire(char *dst,const struct journal_entry *e) {
    const char *wire=e->domain+e->wire;
    if (!e->packed) { memcpy(dst,wire,(size_t)e->wire_size+1); return; }
    for (const unsigned char *p=(const unsigned char *)wire;*p;p++) {
        if (*p>TOKEN_COUNT) *dst++=(char)*p;
        else {
            unsigned k=*p-1;
            memcpy(dst,tokens[k].text,tokens[k].len);
            dst+=tokens[k].len;
        }
    }
    *dst=0;
}
static struct journal_entry *pack_event(struct json_object *event) {
    const char *domain=event_string(event,"domain"), *path=event_string(event,"path");
    const char *peer=event_string(event,"peer");
    size_t wire_size;
    const char *wire=json_object_to_json_string_length(event,JSON_C_TO_STRING_PLAIN,&wire_size);
    if (!wire || wire_size>=UINT32_MAX) return NULL;
    struct json_object *answers=json_object_object_get(event,"answers");
    size_t count=json_object_is_type(answers,json_type_array) ? json_object_array_length(answers) : 0;
    char compact[COMPACT_LIMIT];
    size_t stored=wire_size<sizeof(compact) ? compact_wire(wire,wire_size,compact) : wire_size;
    uint64_t size=(uint64_t)sizeof(struct journal_entry)+strlen(domain)+strlen(path)+strlen(peer)+stored+4;
    for (size_t i=0;i<count;i++) size+=strlen(json_object_get_string(json_object_array_get_idx(answers,i)))+1;
    if (size>UINT32_MAX) return NULL;
    struct journal_entry *entry=malloc((size_t)size);
    if (!entry) return NULL;
    char *dst=append_string(entry->domain,domain);
    entry->path=(uint32_t)(dst-entry->domain);
    dst=append_string(dst,path);
    entry->search=(uint32_t)(dst-entry->domain);
    dst=append_string(dst,peer);
    for (size_t i=0;i<count;i++) dst=append_string(dst,json_object_get_string(json_object_array_get_idx(answers,i)));
    atomic_init(&entry->refs,1);
    entry->wire=(uint32_t)(dst-entry->domain);
    entry->wire_size=(uint32_t)wire_size;
    entry->packed=stored<wire_size;
    memcpy(dst,entry->packed ? compact : wire,stored+1);
    entry->diagnostic=json_object_get_boolean(json_object_object_get(event,"diagnostic"));
    return entry;
}
void telemetry_watchdog(struct telemetry *t,struct json_object *event,const uint8_t *answer) {
    t->watchdog_queries++;
    if ((answer[3]&15) || !dns_u16(answer+6)) t->watchdog_errors++;
    if (event) {
        json_object_object_add(event,"diagnostic",json_object_new_boolean(true));
        json_object_object_add(event,"watchdog",json_object_new_boolean(true));
        telemetry_record(t,event);
    }
}
void telemetry_record(struct telemetry *t,struct json_object *event) {
    if (!event) return;
    bool diagnostic=json_object_get_boolean(json_object_object_get(event,"diagnostic"));
    const char *domain=json_object_get_string(json_object_object_get(event,"domain"));
    bool marker=domain && dns_service_marker(domain);
    if (marker) return;
    json_number(event,"id",++t->sequence);
    if (!diagnostic) {
        const char *path=json_object_get_string(json_object_object_get(event,"path"));
        const char *code=json_object_get_string(json_object_object_get(event,"rcode"));
        const char *type=json_object_get_string(json_object_object_get(event,"type"));
        struct json_object *rd=NULL;
        if (json_object_object_get_ex(event,"rd",&rd) && !json_object_get_boolean(rd)) {
            unsigned i=0;
            while (i<6 && strcmp(code,reply_names[i])) i++;
            t->rd0_replies[i]++;
        }
        bool failed=!strcmp(code,"SERVFAIL") || !strcmp(code,"REFUSED") || !strcmp(code,"FORMERR");
        bool shared=json_object_get_boolean(json_object_object_get(event,"waited_for_reply"));
        struct json_object *flag=json_object_object_get(event,"coalesced");
        bool coalesced=flag ? json_object_get_boolean(flag) : shared;
        int group=json_object_get_int(json_object_object_get(event,"coalesce_group"));
        bool delayed=json_object_get_int64(json_object_object_get(event,"deferred_ms"))>0;
        bool expired=!strcmp(event_string(event,"origin"),"stale") ||
                     json_object_get_boolean(json_object_object_get(event,"expired_cache"));
        count_query(t,path,type,failed,json_object_get_boolean(json_object_object_get(event,"client_reply")),!strcmp(code,"SERVFAIL"),
                    json_object_get_int(json_object_object_get(event,"dnssec_ede")),
                    json_object_get_boolean(json_object_object_get(event,"local_refusal")),
                    json_object_get_double(json_object_object_get(event,"milliseconds")),
                    json_object_get_boolean(json_object_object_get(event,"dns_ai")),
                    json_object_get_string(json_object_object_get(event,"ai_note")),shared,delayed,expired,
                    coalesced,group>0 ? (unsigned)group : 0,event);
    }
    if (t->logging) {
        if (!t->events) t->events=calloc(t->capacity,sizeof(*t->events));
        if (!t->events) return;
        struct journal_entry *entry=pack_event(event);
        if (!entry) return;
        release_entry(t->events[t->next]);
        t->events[t->next]=entry;
        t->next=(t->next+1)%t->capacity;
        if (t->used<t->capacity) t->used++;
    }
}

static const struct journal_entry *recent_entry(const struct telemetry *t,size_t i) {
    return t->events[(t->next+t->capacity-1-i)%t->capacity];
}
/* Pin immutable rows while holding the ring lock. Scans, allocation of the
 * response and JSON copying then proceed concurrently with DNS writers. */
struct journal_view *telemetry_pin(const struct telemetry *t,size_t offset,size_t limit) {
    size_t count=offset<t->used ? t->used-offset : 0;
    if (count>limit) count=limit;
    struct journal_view *v=malloc(sizeof(*v)+count*sizeof(*v->rows));
    if (!v) return NULL;
    v->count=count; v->retained=t->used; v->capacity=t->capacity; v->logging=t->logging;
    for (size_t i=0;i<count;i++) {
        struct journal_entry *e=t->events[(t->next+t->capacity-1-offset-i)%t->capacity];
        atomic_fetch_add_explicit(&e->refs,1,memory_order_relaxed);
        v->rows[i]=e;
    }
    return v;
}

void telemetry_unpin(struct journal_view *v) {
    if (!v) return;
    for (size_t i=0;i<v->count;i++) release_entry(v->rows[i]);
    free(v);
}

size_t telemetry_export_size(const struct journal_view *v) {
    size_t size=2;
    for (size_t i=0;i<v->count;i++) size+=v->rows[i]->wire_size+(i!=0);
    return size;
}

/* Each block stays valid until the consumer requests another one. Packed
 * rows fit COMPACT_LIMIT. Larger rows are already plain, pinned JSON. */
size_t telemetry_next_block(struct journal_stream *stream,const char **data) {
    const struct journal_view *v=stream->view;
    char *block=stream->block;
    size_t used=0;
    *data=block;
    while (stream->row<=v->count) {
        if (!stream->separator_sent) {
            if (!stream->row) block[used++]='[';
            else if (stream->row<v->count) block[used++]=',';
            stream->separator_sent=true;
        }
        if (stream->row==v->count) {
            block[used++]=']';
            stream->row++;
            break;
        }
        const struct journal_entry *e=v->rows[stream->row];
        if (used && e->wire_size>=sizeof(stream->block)-used) break;
        stream->row++;
        stream->separator_sent=false;
        if (e->wire_size>=sizeof(stream->block)) {
            *data=e->domain+e->wire;
            return e->wire_size;
        }
        copy_wire(block+used,e);
        used+=e->wire_size;
    }
    return used;
}

char *telemetry_export_view(const struct journal_view *v) {
    size_t size=telemetry_export_size(v)+1;
    char *array=malloc(size);
    if (!array) return NULL;
    char *dst=array;
    *dst++='[';
    for (size_t i=0;i<v->count;i++) {
        const struct journal_entry *entry=v->rows[i];
        if (i) *dst++=',';
        copy_wire(dst,entry);
        dst+=entry->wire_size;
    }
    *dst++=']';
    *dst=0;
    return array;
}

char *telemetry_journal_export(const struct telemetry *t) {
    struct journal_view *v=telemetry_pin(t,0,SIZE_MAX);
    char *result=v ? telemetry_export_view(v) : NULL;
    telemetry_unpin(v);
    return result;
}

static bool contains_search(const char *text,const char *search,size_t length) {
    for (; text && *text; text++)
        if (!strncasecmp(text,search,length)) return true;
    return false;
}

static bool matches_search(const struct journal_entry *entry,const char *search,size_t length) {
    if (contains_search(entry->domain,search,length)) return true;
    for (const char *p=entry->domain+entry->search;p<entry->domain+entry->wire;p+=strlen(p)+1)
        if (contains_search(p,search,length)) return true;
    return false;
}

static bool journal_mask(const char *search,size_t search_length,char *pattern) {
    bool mask=search_length>1 && search_length<DNS_MAX_NAME+2 &&
              (search[0]=='*' || search[search_length-1]=='*');
    if (mask) {
        for (size_t i=0;i<search_length;i++) pattern[i]=(char)tolower((unsigned char)search[i]);
        pattern[search_length]=0;
    }
    return mask;
}

static bool journal_matches(const struct journal_entry *entry,const char *search,const char *path,
                            const char *pattern,size_t search_length,bool mask) {
    return !((*path && strcmp(path,entry->domain+entry->path)) ||
            (mask ? !hosts_pattern_matches(pattern,entry->domain) :
             search_length && !matches_search(entry,search,search_length)));
}

char *telemetry_journal_page(const struct journal_view *v,int limit,int offset,const char *search,const char *path) {
    const struct journal_entry *rows[100];
    size_t used=0,bytes=0,filtered=0,length=strlen(search);
    char pattern[DNS_MAX_NAME+2],header[192];
    bool mask=journal_mask(search,length,pattern);
    if (limit<0 || limit>100 || offset<0) return NULL;
    if (!length && !*path) {
        filtered=v->retained;
        for (size_t i=0;i<v->count && used<(size_t)limit;i++)
            rows[used++]=v->rows[i];
    } else {
        for (size_t i=0;i<v->count;i++) {
            const struct journal_entry *entry=v->rows[i];
            if (!journal_matches(entry,search,path,pattern,length,mask)) continue;
            if (filtered++>=(size_t)offset && used<(size_t)limit) rows[used++]=entry;
        }
    }
    int n=snprintf(header,sizeof(header),"{\"logging\":%s,\"capacity\":%zu,\"retained\":%zu,"
                   "\"filtered\":%zu,\"offset\":%d,\"limit\":%d,\"rows\":[",
                   v->logging?"true":"false",v->capacity,v->retained,filtered,offset,limit);
    for (size_t i=0;i<used;i++) bytes+=rows[i]->wire_size+(i!=0);
    char *body=malloc((size_t)n+bytes+3);
    if (!body) return NULL;
    memcpy(body,header,n);
    char *dst=body+n;
    for (size_t i=0;i<used;i++) {
        if (i) *dst++=',';
        copy_wire(dst,rows[i]);
        dst+=rows[i]->wire_size;
    }
    memcpy(dst,"]}",3);
    return body;
}

void telemetry_counters(const struct telemetry *t,struct json_object *out) {
    time_t minute=time(NULL)/60;
    const struct telemetry_bucket *b=&t->buckets[(size_t)minute%1440];
    json_number(out,"total",t->total);
    json_number(out,"minute",b->minute==minute ? b->total : 0);
    json_number(out,"errors",t->errors);
    for (size_t i=0;i<sizeof(path_names)/sizeof(*path_names);i++)
        if (!strcmp(path_names[i],"cache")) json_number(out,"cache",t->paths[i]);
    json_object_object_add(out,"mean_ms",json_object_new_double(t->total ? t->duration/t->total : 0));
}

struct json_object *telemetry_snapshot(struct telemetry *t,int limit,int offset,
                                      const char *search,const char *path) {
    struct json_object *out=json_object_new_object(), *rows=json_object_new_array();
    struct json_object *paths=json_object_new_object(), *types=json_object_new_object();
    struct json_object *buckets=json_object_new_array(), *top=json_object_new_object();
    json_object_object_add(out,"rows",rows); json_object_object_add(out,"paths",paths);
    json_object_object_add(out,"types",types); json_object_object_add(out,"buckets",buckets);
    json_object_object_add(out,"top_domains",top);
    uint64_t now_ms=monotonic_ms();
    uint64_t uptime_ms=now_ms!=UINT64_MAX && now_ms>=t->started_monotonic_ms
        ? now_ms-t->started_monotonic_ms : 0;
    json_timestamp(out,"started",time(NULL)-(time_t)(uptime_ms/1000));
    json_number(out,"uptime_seconds",(int64_t)(uptime_ms/1000));
    json_number(out,"total",t->total); json_number(out,"errors",t->errors);
    struct json_object *rd0=json_object_new_object();
    for (unsigned i=0;i<7;i++) json_number(rd0,reply_names[i],t->rd0_replies[i]);
    json_object_object_add(out,"rd0_replies",rd0);
    json_number(out,"cache_shared",t->cache_shared);
    json_number(out,"cache_expired_replies",t->cache_expired_replies);
    json_number(out,"cache_delayed",t->cache_delayed);
    json_number(out,"ready_cache",t->ready_cache);
    json_number(out,"shared_replies",t->shared_replies);
    json_number(out,"watchdog_queries",t->watchdog_queries);
    json_number(out,"watchdog_errors",t->watchdog_errors);
    json_number(out,"attempt_timeouts",t->attempt_timeouts);
    json_number(out,"rd0_attempt_timeouts",t->rd0_attempt_timeouts);
    struct json_object *errors=json_object_new_object();
    json_number(errors,"ptr",t->ptr_errors);
    json_number(errors,"dns_ai",t->ai_errors);
    json_number(errors,"other",t->errors-t->ptr_errors-t->ai_errors);
    json_object_object_add(out,"error_counts",errors);
    struct json_object *ai=json_object_new_object();
    json_number(ai,"attempted",t->ai_attempted);
    json_number(ai,"coalesced",t->ai_coalesced);
    json_number(ai,"paused",t->ai_paused);
    json_number(ai,"queued",t->ai_queued);
    json_number(ai,"other",t->ai_errors-t->ai_attempted-t->ai_coalesced-t->ai_paused-t->ai_queued);
    json_object_object_add(out,"dns_ai_errors",ai);
    json_number(out,"dnssec_refusals",t->dnssec_refusals);
    validation_snapshot(t,out,limit>0);
    json_number(out,"cached_ptr_errors",t->cached_ptr_errors);
    json_number(out,"capacity",t->capacity); json_number(out,"retained",t->used);
    json_number(out,"offset",offset); json_number(out,"limit",limit);
    json_object_object_add(out,"logging",json_object_new_boolean(t->logging));
    json_object_object_add(out,"mean_ms",json_object_new_double(t->total ? t->duration/t->total : 0));
    for (size_t i=0;i<sizeof(path_names)/sizeof(*path_names);i++)
        json_number(paths,path_names[i],t->paths[i]);
    for (size_t i=0;i<18;i++) if (t->types[i]) json_number(types,type_names[i],t->types[i]);
    int count=0;
    char pattern[DNS_MAX_NAME+2];
    size_t search_length=strlen(search);
    bool mask=journal_mask(search,search_length,pattern);
    for (size_t i=0;limit>0 && i<t->used;i++) {
        const struct journal_entry *entry=recent_entry(t,i);
        const char *domain=entry->domain;
        if (!entry->diagnostic) {
            int64_t n=json_object_get_int64(json_object_object_get(top,domain));
            json_number(top,domain,n+1);
        }
        if (!journal_matches(entry,search,path,pattern,search_length,mask)) continue;
        if (count>=offset && json_object_array_length(rows)<(size_t)limit) {
            char expanded[COMPACT_LIMIT];
            if (entry->packed) copy_wire(expanded,entry);
            struct json_object *copy=json_tokener_parse(entry->packed ? expanded : entry->domain+entry->wire);
            if (copy) json_object_array_add(rows,copy);
        }
        count++;
    }
    json_number(out,"filtered",count);
    struct json_object *peaks=json_object_new_array();
    json_object_object_add(out,"error_peaks",peaks);
    for (unsigned i=0;i<16;i++) {
        const struct error_peak *p=&t->peaks[(t->peak_next+16-i)%16];
        if (!p->errors) break;
        struct json_object *o=json_object_new_object();
        json_timestamp(o,"at",p->minute*60);
        json_number(o,"total",p->total); json_number(o,"errors",p->errors);
        json_number(o,"ptr",p->ptr); json_number(o,"dns_ai",p->ai);
        json_number(o,"independent",p->independent);
        json_number(o,"coalesced",p->coalesced);
        json_number(o,"max_group",p->max_group);
        struct json_object *failures=json_object_new_array();
        json_object_object_add(o,"failures",failures);
        const struct peak_failure *sorted[sizeof(p->failures)/sizeof(*p->failures)];
        size_t n=0;
        for (size_t j=0;j<sizeof(sorted)/sizeof(*sorted);j++) {
            const struct peak_failure *f=&p->failures[j];
            if (!f->count) continue;
            size_t k=n++;
            while (k && sorted[k-1]->count<f->count) {
                sorted[k]=sorted[k-1];
                k--;
            }
            sorted[k]=f;
        }
        for (size_t j=0;j<n;j++) {
            struct json_object *item=json_object_new_object();
            json_string(item,"server",sorted[j]->server);
            json_string(item,"reason",sorted[j]->reason);
            json_number(item,"count",sorted[j]->count);
            json_object_array_add(failures,item);
        }
        json_object_array_add(peaks,o);
    }
    time_t now=time(NULL)/60;
    for (int i=1439;i>=0;i--) {
        const struct telemetry_bucket *b=&t->buckets[(size_t)(now-i)%1440];
        if (b->minute!=now-i || (!b->total && !b->timeouts)) continue;
        struct json_object *o=json_object_new_object();
        json_number(o,"minute",b->minute); json_number(o,"total",b->total);
        json_number(o,"local",b->local); json_number(o,"cache",b->cache);
        json_number(o,"remote",b->remote); json_number(o,"errors",b->errors);
        if (b->servfail) json_number(o,"servfail",b->servfail);
        if (b->dnssec) json_number(o,"dnssec_refusals",b->dnssec);
        if (b->timeouts) json_number(o,"attempt_timeouts",b->timeouts);
        json_object_array_add(buckets,o);
    }
    return out;
}
