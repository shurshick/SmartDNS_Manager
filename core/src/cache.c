/* SPDX-License-Identifier: MIT */
#include "cache.h"
#include <stdlib.h>
#include <string.h>

/* Keep short-lived failure markers out of the four-way answer table.
 * The tail is shared by all clients and never holds a reply packet. */
enum {
    PTR_SLOTS=16,
    CACHE_MIN_BYTES=1024*1024, CACHE_MAX_BYTES=8*1024*1024,
    /* Preserve complete DNS answers and ordinary/EDNS queries up to the
     * shared-flight query limit. An oversized query cannot fill the cache. */
    CACHE_ENTRY_BYTES=DNS_MAX_PACKET+4096
};
static size_t slots(const struct dns_cache *cache) {
    return cache->capacity ? cache->capacity+PTR_SLOTS : 0;
}

/* Fold only the uncompressed QNAME. Keep flags, type, class and EDNS
 * byte-exact except the advertised UDP size in empty EDNS(0). Signed or option-bearing requests retain their full key. */
static size_t plain_end(const uint8_t *p,size_t n) {
    if (n<17 || (p[2]&0xf8) || dns_u16(p+4)!=1 || dns_u32(p+6)) return 0;
    size_t i=12;
    while (i<n && p[i]) {
        if (p[i]>63) return 0;
        i+=1+p[i];
    }
    if (i>=n || i>266 || i+5>n) return 0;
    if (!dns_u16(p+10)) return i+5==n ? i : 0;
    return dns_u16(p+10)==1 && i+16==n && !p[i+5] && dns_u16(p+i+6)==41 &&
        !dns_u16(p+i+14) ? i : 0;
}
static bool empty_opt(const uint8_t *p,size_t end) {
    return end && dns_u16(p+10)==1 && !(dns_u32(p+end+10)&~0x8000u);
}
static uint8_t fold(uint8_t c) {
    return c>='A' && c<='Z' ? c+32 : c;
}
static uint64_t key_hash(const uint8_t *data, size_t length) {
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t end=plain_end(data,length);
    bool opt=empty_opt(data,end);
    for (size_t i = 2; i < length; i++) {
        if (opt && (i==end+8 || i==end+9)) continue;
        hash ^= i>=12 && i<end ? fold(data[i]) : data[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash ^ (hash>>32);
}
/* A pending exchange has no reply yet. Before echoing a different spelling
 * require the same uncompressed question in the returned packet too. */
bool cache_case_match(const uint8_t *key,const uint8_t *query,size_t n,
                      const uint8_t *reply,size_t len) {
    if (n<17 || memcmp(key+2,query+2,10)) return false;
    size_t end=plain_end(query,n);
    if (!end || end!=plain_end(key,n)) return false;
    if (empty_opt(query,end)) {
        if (memcmp(key+end,query+end,8) || memcmp(key+end+10,query+end+10,6)) return false;
    } else if (memcmp(key+end,query+end,n-end)) return false;
    if (reply && (len<end+5 || dns_u16(reply+4)!=1 || memcmp(reply+end,query+end,5))) return false;
    for (size_t i=12;i<end;i++)
        if (fold(key[i])!=fold(query[i]) || (reply && fold(reply[i])!=fold(query[i]))) return false;
    return true;
}
static bool key_matches(const struct cache_item *item,const uint8_t *query,size_t n) {
    return !memcmp(item->wire+2,query+2,n-2) ||
        cache_case_match(item->wire,query,n,item->wire+n,item->answer_size);
}
void cache_echo_question(const uint8_t *query,size_t size,uint8_t *answer,bool exact) {
    dns_put16(answer,dns_u16(query));
    if (!exact) {
        size_t end=plain_end(query,size);
        if (end>12) memcpy(answer+12,query+12,end-12);
    }
}
int cache_init(struct dns_cache *cache, size_t capacity) {
    memset(cache, 0, sizeof(*cache));
    if (!capacity) return 0;
    if (capacity > 1000000) return -1;
    cache->items = calloc(capacity+PTR_SLOTS, sizeof(*cache->items));
    if (!cache->items) return -1;
    cache->capacity = capacity;
    size_t budget=capacity*1024;
    cache->budget=budget<CACHE_MIN_BYTES ? CACHE_MIN_BYTES : budget>CACHE_MAX_BYTES ? CACHE_MAX_BYTES : budget;
    return 0;
}
static size_t entry_bytes(const struct cache_item *item) {
    return (size_t)item->key_size+item->answer_size;
}
static void close_prefetch(struct dns_cache *cache,struct cache_item *item,bool used) {
    if (!item->prefetched) return;
    item->prefetched=false;
    if (used) cache->prefetch_used++;
    else cache->prefetch_unused++;
}
static void remove_entry(struct dns_cache *cache,struct cache_item *item) {
    if (item->wire && item<cache->items+cache->capacity) {
        cache->bytes-=entry_bytes(item);
        cache->used--;
    }
    close_prefetch(cache,item,false);
    free(item->wire); free(item->upstream);
    memset(item,0,sizeof(*item));
}
void cache_clear(struct dns_cache *cache) {
    for (size_t i=0;i<slots(cache);i++) remove_entry(cache,&cache->items[i]);
    free(cache->refused);
    cache->refused=NULL;
    cache->bytes=cache->used=cache->cursor=0;
}
void cache_clear_ai(struct dns_cache *cache,unsigned profile) {
    if (!profile) return;
    for (size_t i=0;i<cache->capacity;i++) {
        struct cache_item *item=&cache->items[i];
        if (!item->wire || item->owner_profile!=profile) continue;
        remove_entry(cache,item);
    }
}
static time_t grace_window(const struct cache_item *item) {
    time_t ttl=item->expires-item->created;
    return ttl>=150 ? 300 : ttl*2;
}
static bool discard_expired(const struct cache_item *item,time_t now) {
    time_t grace=item->optimistic ? grace_window(item) : item->ai_profile ? 600 : item->normal_stale ? 60 : 0;
    return now>=item->expires && now-item->expires>=grace;
}
static void prune_entries(struct dns_cache *cache,time_t now,size_t count) {
    for (size_t i=0;i<count;i++) {
        struct cache_item *item=&cache->items[i];
        if (item->wire && (now<item->created ||
            discard_expired(item,now))) remove_entry(cache,item);
    }
}
void cache_prune(struct dns_cache *cache,time_t now) {
    prune_entries(cache,now,slots(cache));
}
void cache_free(struct dns_cache *cache) {
    cache_clear(cache); free(cache->items); memset(cache, 0, sizeof(*cache));
}
static struct cache_item *find(struct dns_cache *cache, const uint8_t *query,
                               size_t size, uint64_t hash) {
    if (!cache->capacity || size < 12) return NULL;
    /* Four-way bounded lookup avoids linear scans at the default 4096 entries. */
    for (size_t i = 0; i < 4 && i < cache->capacity; i++) {
        struct cache_item *item = &cache->items[(hash+i)%cache->capacity];
        if (item->wire && item->hash == hash && item->key_size == size &&
            key_matches(item,query,size)) return item;
    }
    return NULL;
}
void cache_forget(struct dns_cache *cache,const uint8_t *query,size_t length) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    if (!item) return;
    remove_entry(cache,item);
}

/* The original wire key is kept intact for lookup, replay and replacement.
 * Accept one canonical subnet, padding and an empty TCP keepalive request. */
enum { HAS_ECS=1, HAS_PADDING=2, HAS_KEEPALIVE=4 };
static int refresh_options(const uint8_t *p,size_t n,size_t pos) {
    if (dns_u32(p+6)) return -1;
    if (pos==n) return dns_u16(p+10) ? -1 : 0;
    if (dns_u16(p+10)!=1 || n-pos<11 || p[pos] || dns_u16(p+pos+1)!=41 ||
        dns_u32(p+pos+5) || pos+11+dns_u16(p+pos+9)!=n) return -1;
    int seen=0;
    for (pos+=11;pos<n;) {
        if (n-pos<4) return -1;
        unsigned code=dns_u16(p+pos),len=dns_u16(p+pos+2);
        pos+=4;
        if (len>n-pos) return -1;
        int kind;
        if (code==8) {
            if (len<4 || p[pos+3]) return -1;
            unsigned family=dns_u16(p+pos),bits=p[pos+2];
            if ((family!=1 && family!=2) || bits>(family==1 ? 32U : 128U) ||
                len!=4+(bits+7)/8 || ((bits%8) && (p[pos+len-1] & (255u>>(bits%8))))) return -1;
            kind=HAS_ECS;
        } else if (code==12) kind=HAS_PADDING;
        else if (code==11 && !len) kind=HAS_KEEPALIVE;
        else return -1;
        if (seen & kind) return -1;
        seen|=kind;
        pos+=len;
    }
    return seen;
}

/* Keep the stricter outage-only and DNS-AI rules unchanged. */
static void mark_address(struct cache_item *item,const uint8_t *query,size_t length,unsigned profile,int *options) {
    if (item) {
        item->owner_profile=(uint8_t)profile;
        item->normal_stale=false;
        item->ai_profile=0;
    }
    if (!item || length>512 || (query[3]&16)) return;
    struct dns_question q;
    if (dns_question(query,length,&q) || q.class_id!=1 || (q.type!=1 && q.type!=28)) return;
    if (options) {
        *options=refresh_options(query,length,q.end);
        if (*options<0) return;
    } else if (length!=q.end && (length!=q.end+11 || query[q.end] || dns_u16(query+q.end+1)!=41 ||
        dns_u32(query+q.end+5) || dns_u16(query+q.end+9))) return;
    const uint8_t *r=item->wire+length;
    size_t n=item->answer_size;
    if ((r[3]&63) || !dns_u16(r+6) || dns_question(r,n,&q)) return;
    size_t pos=q.end;
    bool address=false;
    unsigned count=dns_u16(r+6)+dns_u16(r+8)+dns_u16(r+10);
    for (unsigned i=0;i<count;i++) {
        if (dns_name(r,n,&pos,NULL) || pos+10>n) return;
        unsigned type=dns_u16(r+pos);
        if (type==41) {
            if (dns_u32(r+pos+4) || dns_u16(r+pos+8)) return;
        } else if (type!=1 && type!=28 && type!=5 && type!=2) return;
        if (i<dns_u16(r+6) && type==q.type) address=true;
        pos+=10+dns_u16(r+pos+8);
    }
    if (address) {
        item->ai_profile=profile;
        item->normal_stale=!profile;
    }
}
void cache_mark_ai(struct dns_cache *cache,const uint8_t *query,size_t length,unsigned profile) {
    if (profile && profile<DNS_AI_PROFILE_COUNT) mark_address(find(cache,query,length,key_hash(query,length)),query,length,profile,NULL);
}
void cache_mark_normal(struct dns_cache *cache,const uint8_t *query,size_t length) {
    if (length>=12 && !(query[3]&0x30)) mark_address(find(cache,query,length,key_hash(query,length)),query,length,0,NULL);
}

static int stale_address(struct dns_cache *cache,const uint8_t *query,size_t size,unsigned profile,
                   uint8_t *answer,size_t *length,time_t now) {
    struct cache_item *item=find(cache,query,size,key_hash(query,size));
    if (!item || item->ai_profile!=profile || (!profile && !item->normal_stale) ||
        now<item->expires || discard_expired(item,now)) return 0;
    *length=item->answer_size;
    memcpy(answer,item->wire+size,*length);
    uint32_t ttl;
    if (dns_age(answer,*length,UINT32_MAX,&ttl)) return 0;
    cache_echo_question(query,item->key_size,answer,!memcmp(item->wire+2,query+2,item->key_size-2));
    item->refresh=profile!=0;
    return 1;
}

int cache_stale_ai(struct dns_cache *cache,const uint8_t *query,size_t size,unsigned profile,
                   uint8_t *answer,size_t *length,time_t now) {
    return profile && stale_address(cache,query,size,profile,answer,length,now);
}
const char *cache_stale_miss(struct dns_cache *cache,const uint8_t *query,size_t size,time_t now) {
    struct dns_question q;
    if (!cache->capacity) return "disabled";
    if (dns_question(query,size,&q) || (q.type!=1 && q.type!=28)) return "type";
    struct cache_item *item=find(cache,query,size,key_hash(query,size));
    if (!item) return "missing";
    if (!item->normal_stale) return "ineligible";
    return discard_expired(item,now) ? "expired" : "unusable";
}

int cache_stale_normal(struct dns_cache *cache,const uint8_t *query,size_t size,
                       uint8_t *answer,size_t *length,time_t now) {
    return stale_address(cache,query,size,0,answer,length,now);
}

size_t cache_refresh_ai(struct dns_cache *cache,unsigned profile,uint8_t query[512],time_t now) {
    for (size_t i=0;i<cache->capacity;i++) {
        struct cache_item *item=&cache->items[i];
        if (item->refresh && item->ai_profile==profile && now>=item->expires &&
            now-item->expires<600 && item->key_size<=512) {
            item->refresh=false;
            memcpy(query,item->wire,item->key_size);
            return item->key_size;
        }
    }
    return 0;
}

void cache_set_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char *origin,const char *upstream) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    if (!item) return;
    free(item->upstream);
    item->upstream=strdup(upstream ? upstream : "");
    item->origin=origin;
}
void cache_get_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char **origin,const char **upstream) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    *origin=item && item->origin ? item->origin : "";
    *upstream=item && item->upstream ? item->upstream : "";
}
static int fresh_reply(const struct cache_item *item,const uint8_t *query,
                       uint8_t *answer,size_t *answer_length,time_t now) {
    if (!item || now < item->created || now >= item->expires) return 0;
    size_t size = item->answer_size;
    memcpy(answer, item->wire+item->key_size, size);
    uint32_t ttl;
    if (dns_age(answer, size, (uint32_t)(now-item->created), &ttl)) return 0;
    cache_echo_question(query,item->key_size,answer,!memcmp(item->wire+2,query+2,item->key_size-2));
    *answer_length = size;
    return 1;
}
int cache_get(struct dns_cache *cache, const uint8_t *query, size_t length,
              uint8_t *answer, size_t *answer_length, time_t now) {
    return fresh_reply(find(cache,query,length,key_hash(query,length)),query,answer,answer_length,now);
}
/* Evict by earliest expiration, including ties as needed. Selecting the
 * expiration cutoff avoids a full scan for every small victim when one
 * large reply enters a cache with many slots. Only run under byte pressure. */
static void evict_to_fit(struct dns_cache *cache,size_t payload) {
    size_t room=cache->budget-payload;
    if (cache->bytes<=room) return;
    size_t need=cache->bytes-room,oldest_bytes=0;
    time_t first=0,last=0;
    for (size_t i=0;i<cache->capacity;i++) {
        const struct cache_item *item=&cache->items[i];
        if (!item->wire) continue;
        if (!oldest_bytes) first=last=item->expires;
        if (item->expires<first) { first=item->expires; oldest_bytes=0; }
        if (item->expires==first) oldest_bytes+=entry_bytes(item);
        if (item->expires>last) last=item->expires;
    }
    if (oldest_bytes<need) {
        while (first<last) {
            /* The unsigned distance also handles signed time_t values. */
            time_t middle=first+(time_t)(((uint64_t)last-(uint64_t)first)/2);
            size_t found=0;
            for (size_t i=0;i<cache->capacity && found<need;i++) {
                const struct cache_item *item=&cache->items[i];
                if (item->wire && item->expires<=middle) found+=entry_bytes(item);
            }
            if (found>=need) last=middle;
            else first=middle+1;
        }
    }
    for (size_t i=0;i<cache->capacity;i++) {
        struct cache_item *item=&cache->items[i];
        if (item->wire && item->expires<first) { cache->evicted++; remove_entry(cache,item); }
    }
    for (size_t i=0;i<cache->capacity && cache->bytes>room;i++) {
        struct cache_item *item=&cache->items[i];
        if (item->wire && item->expires==first) { cache->evicted++; remove_entry(cache,item); }
    }
}
int cache_store(struct dns_cache *cache, const uint8_t *query, size_t length,
                const uint8_t *answer, size_t answer_length, time_t now, uint32_t max_ttl) {
    return cache_store_refresh(cache,query,length,answer,answer_length,now,max_ttl,0);
}
/* Track the dispatch identity across expiry, replacement and cancellation.
 * Consume it under cache_lock before a client can see the new answer. */
static bool take_prefetch_id(struct dns_cache *cache,uint64_t id) {
    if (!id) return false;
    for (unsigned i=0;i<2;i++) {
        if (cache->prefetch_ids[i]!=id) continue;
        cache->prefetch_ids[i]=0;
        return true;
    }
    return false;
}
int cache_store_refresh(struct dns_cache *cache, const uint8_t *query, size_t length,
                const uint8_t *answer, size_t answer_length, time_t now, uint32_t max_ttl, uint64_t id) {
    if (!cache->capacity || length < 12 || answer_length < 12 ||
        length > DNS_MAX_PACKET || answer_length > DNS_MAX_PACKET) return 0;
    size_t payload=length+answer_length;
    if (payload>CACHE_ENTRY_BYTES || payload>cache->budget) return 0;
    unsigned flags = dns_u16(answer+2), rcode = flags & 15;
    if ((flags & 0x0200) || (rcode != 0 && rcode != 3)) return 0;
    /* NODATA needs an authority SOA. A referral, bare NOERROR or an
     * unrelated authority RR must not establish an IPv6 negative TTL. */
    struct dns_question q;
    size_t soa_ttl=0;
    if (!rcode && !dns_u16(answer+6) && !dns_question(query,length,&q) && q.type==28) {
        struct dns_question echoed;
        if (dns_question(answer,answer_length,&echoed) || echoed.type!=28 ||
            echoed.class_id!=q.class_id || strcmp(echoed.name,q.name)) return 0;
        size_t pos=echoed.end;
        for (unsigned i=0;i<dns_u16(answer+8);i++) {
            char owner[DNS_MAX_NAME];
            if (dns_name(answer,answer_length,&pos,owner) || pos+10>answer_length) return 0;
            if (dns_u16(answer+pos)==6 && dns_u16(answer+pos+2)==q.class_id) {
                size_t n=strlen(q.name),z=strlen(owner);
                if (soa_ttl || z>n || (z && (strcmp(q.name+n-z,owner) ||
                    (n>z && q.name[n-z-1]!='.')))) return 0;
                soa_ttl=pos+4;
            }
            pos+=10+dns_u16(answer+pos+8);
        }
        if (!soa_ttl) return 0;
    }
    uint8_t *data = malloc(payload);
    if (!data) return -1;
    memcpy(data, query, length);
    uint32_t ttl;
    memcpy(data+length, answer, answer_length);
    if (dns_age(data+length, answer_length, 0, &ttl)) { free(data); return 0; }
    if (ttl > max_ttl) ttl = max_ttl;
    if (!ttl) { free(data); return 0; }
    if (soa_ttl) dns_put32(data+length+soa_ttl,ttl);
    uint64_t hash = key_hash(query, length);
    struct cache_item *victim = find(cache, query, length, hash);
    if (!victim) {
        for (size_t i = 0; i < 4 && i < cache->capacity; i++) {
            struct cache_item *item = &cache->items[(hash+i)%cache->capacity];
            /* An expired address can still cover an outage. Look through
             * all four ways before evicting it, without displacing fresh data. */
            if (!item->wire || discard_expired(item,now)) {
                victim=item;
                break;
            }
            if (!victim || item->expires < victim->expires) victim = item;
        }
    }
    if (!victim) { free(data); return -1; }
    if (cache->bytes-entry_bytes(victim)>cache->budget-payload)
        prune_entries(cache,now,cache->capacity);
    if (victim->wire && victim->expires>now && victim->hash!=hash) cache->evicted++;
    remove_entry(cache,victim);
    evict_to_fit(cache,payload);
    if (cache->bytes>cache->budget-payload) { free(data); return -1; }
    *victim = (struct cache_item){.wire=data,.answer_size=(uint16_t)answer_length,.key_size=(uint16_t)length,
                                .hash=hash,.created=now,.expires=now+ttl};
    cache->used++;
    if (id && take_prefetch_id(cache,id)) {
        victim->prefetched=true;
        cache->prefetch_saved++;
    }
    cache->bytes+=payload;
    return 1;
}

/* A failure marker is not a DNS answer. Ignore transport-only changes made
 * by proxies, but never mix RD, AD, DO, or client-specific subnet policy.
 * The QR bit puts the marker outside the namespace of ordinary questions. */
size_t cache_ptr_key(const struct dns_question *q,const uint8_t *p,size_t n,
                      uint8_t key[PTR_KEY_CAP]) {
    size_t name_len=strlen(q->name);
    if (q->type!=12 || q->class_id!=1 || !*q->name || (dns_u16(p+2)&~0x0120U) ||
        dns_u32(p+6) || q->end!=name_len+18) return 0;
    size_t used=12+name_len+1;
    memcpy(key+12,q->name,name_len+1);
    size_t pos=q->end;
    unsigned flags=0;
    if (dns_u16(p+10)) {
        if (dns_u16(p+10)!=1 || n<pos+11 || p[pos] || dns_u16(p+pos+1)!=41 ||
            (dns_u32(p+pos+5)&~0x8000U) || pos+11+dns_u16(p+pos+9)!=n) return 0;
        flags=1U | (p[pos+7]&128U);
        pos+=11;
        while (pos<n) {
            if (n-pos<4) return 0;
            unsigned code=dns_u16(p+pos), len=dns_u16(p+pos+2);
            pos+=4;
            if (len>n-pos) return 0;
            /* Keep all non-transport options byte-for-byte, including
             * their type and length. Never return their values on a hit. */
            if (code!=10 && code!=11 && code!=12) {
                if (len+4>PTR_KEY_CAP-used) return 0;
                if (code==8) {
                    if (len<4 || p[pos+3]) return 0;
                    unsigned family=dns_u16(p+pos), bits=p[pos+2];
                    if ((family!=1 && family!=2) || bits>(family==1 ? 32U : 128U) ||
                        len!=4+(bits+7)/8) return 0;
                }
                memcpy(key+used,p+pos-4,len+4);
                used+=len+4;
            }
            pos+=len;
        }
    }
    if (pos!=n) return 0;
    memset(key,0,12);
    dns_put16(key+2,0x8000U|dns_u16(p+2));
    key[4]=(uint8_t)flags;
    return used;
}
static struct cache_item *ptr_slot(struct dns_cache *cache,const uint8_t *key,size_t size,
                                   time_t now,struct cache_item **victim) {
    for (size_t i=0;i<PTR_SLOTS;i++) {
        struct cache_item *item=&cache->items[cache->capacity+(cache->cursor+i)%PTR_SLOTS];
        if (item->wire && item->key_size==size && !memcmp(item->wire,key,size) &&
            now>=item->created && now<item->expires) return item;
        if (victim && (!*victim || item->expires<(*victim)->expires)) *victim=item;
    }
    return NULL;
}
int cache_ptr_failure(struct dns_cache *cache,const uint8_t *query,size_t length,
                      const uint8_t *answer,size_t size,time_t now,uint32_t max_ttl,const char *server) {
    struct dns_question q,r;
    uint8_t key[PTR_KEY_CAP];
    if (!cache->capacity || !max_ttl || dns_question(query,length,&q) || dns_question(answer,size,&r) ||
        r.type!=12 || r.class_id!=1 || strcmp(q.name,r.name) ||
        (dns_u16(answer+2)&~0x0580U)!=0x8002 || dns_u32(answer+6) ||
        (dns_u16(answer+10) && (dns_u16(answer+10)!=1 || size<r.end+11 ||
          answer[r.end] || dns_u16(answer+r.end+1)!=41)) ||
        dns_classify_servfail(answer,size)==DNS_FAILURE_STOP) return 0;
    size_t n=cache_ptr_key(&q,query,length,key);
    if (!n) return 0;
    struct cache_item *item=NULL;
    /* A second completion must not renew an existing failure's deadline. */
    if (ptr_slot(cache,key,n,now,&item)) return 2;
    if (!item) return -1;
    uint8_t *copy=malloc(n);
    if (!copy) return -1;
    memcpy(copy,key,n);
    char *source=strdup(server ? server : "");
    remove_entry(cache,item);
    *item=(struct cache_item){.wire=copy,.key_size=n,.created=now,
                              .expires=now+(max_ttl<5 ? max_ttl : 5),.upstream=source};
    cache->cursor=(size_t)(item-cache->items-cache->capacity+1)%PTR_SLOTS;
    return 1;
}

static int client_reply(struct cache_item *entry,struct dns_cache *cache,const struct dns_question *q,const uint8_t *query,
                       size_t length,uint8_t *answer,size_t *size,time_t now,
                       const char **origin,const char **upstream) {
    if (fresh_reply(entry,query,answer,size,now)) {
        if (origin && upstream) {
            *origin=entry->origin ? entry->origin : "";
            *upstream=entry->upstream ? entry->upstream : "";
        }
        return 1;
    }
    if (!cache->capacity || q->type!=12) return 0;
    uint8_t key[PTR_KEY_CAP];
    size_t n=cache_ptr_key(q,query,length,key);
    if (!n) return 0;
    struct cache_item *item=ptr_slot(cache,key,n,now,NULL);
    if (!item) return 0;
    /* Echo this client's ID and question, never a previous cookie or AD. */
    memcpy(answer,query,q->end);
    dns_put16(answer+2,0x8082U|(dns_u16(query+2)&0x0100U));
    *size=q->end;
    if (key[4]) {
        static const uint8_t opt[]={0,0,41,4,208,0,0,0,0,0,0};
        memcpy(answer+q->end,opt,sizeof(opt));
        answer[q->end+7]=key[4]&128;
        *size+=sizeof(opt);
    }
    if (origin) *origin="ptr_failure";
    if (upstream) *upstream=item->upstream ? item->upstream : "";
    return 1;
}
int cache_client_reply(struct dns_cache *cache,const struct dns_question *q,const uint8_t *query,
                       size_t length,uint8_t *answer,size_t *size,time_t now,
                       const char **origin,const char **upstream) {
    return client_reply(find(cache,query,length,key_hash(query,length)),cache,q,query,length,answer,size,now,origin,upstream);
}
/* The resolver decides if the default route and DNSSEC result allow refresh.
 * Keep outage-only stale answers and DNS-AI on their own policies. */
void cache_allow_refresh(struct dns_cache *cache,const uint8_t *query,size_t n,unsigned credit,unsigned latency_ms) {
    if (n<12 || dns_u16(query+2)!=0x0100) { cache->skip_flags++; return; }
    int options=0;
    struct cache_item *item=find(cache,query,n,key_hash(query,n));
    mark_address(item,query,n,0,&options);
    if (options<0) { cache->skip_edns++; return; }
    if (!item || !item->normal_stale) { cache->skip_answer++; return; }
    item->normal_stale=false;
    if (item->expires-item->created<5) { cache->skip_ttl++; return; }
    item->optimistic=true;
    cache->eligible++;
    if (options & HAS_ECS) cache->with_ecs++;
    if (options & HAS_PADDING) cache->with_padding++;
    /* Integer-second expiry, plus a scan and the last successful exchange.
     * Never refresh earlier than halfway through a short TTL. */
    time_t ttl=item->expires-item->created;
    unsigned lead=ttl>=150 ? 30 : (unsigned)ttl/5;
    unsigned margin=latency_ms>=29000 ? 30 : (latency_ms+1250)/1000;
    if (margin>lead) lead=margin;
    item->lead=(uint8_t)(lead>ttl/2 ? ttl/2 : lead);
    item->credit=credit;
    if (credit==2) cache->recurrent++;
}

unsigned cache_refresh_credit(struct dns_cache *cache,const uint8_t *query,size_t n,uint64_t id) {
    struct cache_item *item=find(cache,query,n,key_hash(query,n));
    if (!item || !id || item->refresh_id!=id) return 0;
    /* A real post-expiry request buys one prefetch. A prefetch alone
     * only carries half credit, so it cannot start another one. */
    if (item->pending) return 2;
    return (item->credit || item->hits>=2) ? 1 : 0;
}

/* Count one lookup per client at ingress, never worker retries or probes. */
int cache_lookup(struct dns_cache *cache,const struct dns_question *q,const uint8_t *query,
                 size_t n,uint8_t *answer,size_t *size,time_t now,const char **origin,const char **upstream,
                 struct stale_info *detail) {
    struct cache_item *item=find(cache,query,n,key_hash(query,n));
    if (client_reply(item,cache,q,query,n,answer,size,now,origin,upstream)) {
        cache->fresh++;
        if (item && item->prefetched) close_prefetch(cache,item,true);
        if (item && item->optimistic && item->hits<UINT8_MAX) item->hits++;
        return 1;
    }
    if (item && now>=item->expires) {
        close_prefetch(cache,item,false);
        if (item->optimistic && !discard_expired(item,now)) {
            memcpy(answer,item->wire+n,item->answer_size);
            uint32_t ttl;
            if (!dns_age(answer,item->answer_size,UINT32_MAX,&ttl)) {
                *size=item->answer_size;
                cache_echo_question(query,n,answer,false);
                if (origin) *origin="stale";
                if (upstream) *upstream=item->upstream ? item->upstream : "";
                if (detail) *detail=(struct stale_info){
                    .ttl=item->expires-item->created,.age=now-item->expires,
                    .hits=item->hits,.lead=item->lead,
                    .reason=item->refresh_id ? "running" : now<item->retry_at ? "retry" :
                            item->pending ? "queued" : item->hits+item->credit<2 ? "cold" : "window"
                };
                item->pending=true;
                cache->stale++;
                return 1;
            }
        }
        cache->expired++;
    }
    cache->misses++;
    return 0;
}

/* Called under cache_lock. Rotate through bounded slices, never queue more
 * than two low priority refreshes. A replacement gets a new identity. */
uint64_t cache_take_refresh(struct dns_cache *cache,time_t now,uint8_t **query,size_t *size) {
    if (!cache->used || cache->active>=2) return 0;
    for (size_t i=0;i<cache->capacity && i<4096;i++) {
        struct cache_item *item=&cache->items[cache->scan++];
        if (cache->scan==cache->capacity) cache->scan=0;
        if (item->prefetched && now>=item->expires) close_prefetch(cache,item,false);
        if (!item->optimistic || item->refresh_id || now<item->retry_at || discard_expired(item,now)) continue;
        time_t left=item->expires-now;
        /* Count a missed window once, even if a stale client arrives later.
         * Expired entries cannot become fresh again without replacement. */
        if (left<=0 && !item->cold && item->hits+item->credit<2) {
            cache->skip_cold++;
            item->cold=true;
        }
        if (!item->pending && (item->hits+item->credit<2 || left<=0 || left>item->lead)) continue;
        *query=malloc(item->key_size);
        if (!*query) return 0;
        *size=item->key_size;
        memcpy(*query,item->wire,*size);
        item->refresh_id=++cache->serial;
        if (!item->pending) {
            cache->prefetch++;
            cache->prefetch_ids[cache->prefetch_ids[0]!=0]=item->refresh_id;
        }
        cache->active++;
        cache->refreshes++;
        return item->refresh_id;
    }
    return 0;
}
bool cache_refresh_current(struct dns_cache *cache,const uint8_t *query,size_t n,uint64_t id) {
    struct cache_item *item=find(cache,query,n,key_hash(query,n));
    return item && id && item->refresh_id==id;
}
void cache_refresh_done(struct dns_cache *cache,const uint8_t *query,size_t n,uint64_t id,time_t now,bool saved) {
    cache->active--;
    if (take_prefetch_id(cache,id)) cache->prefetch_failed++;
    if (saved) cache->updated++;
    else cache->failed++;
    struct cache_item *item=find(cache,query,n,key_hash(query,n));
    if (item && item->refresh_id==id) {
        item->refresh_id=0;
        item->pending=false;
        item->retry_at=now+5;
        item->hits=item->credit=0;
        item->cold=now>=item->expires;
    }
}
