/* SPDX-License-Identifier: MIT
 * ngtcp2 callback integration is based on its MIT simple-client example.
 * The original copyright notice is in LICENSE.ngtcp2-example.
 */
#include "http3.h"
#include "receive.h"
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct quic_state {
    ngtcp2_crypto_conn_ref reference;
    ngtcp2_conn *conn;
    nghttp3_conn *http;
    ngtcp2_crypto_ossl_ctx *crypto;
    SSL *ssl;
    int fd;
    struct sockaddr_storage local, remote;
    socklen_t local_size, remote_size;
    struct stream_request *requests, *active;
    size_t pending, observing;
    /* One reference per upstream handle, including idle pool entries.
     * The index itself never keeps a connection alive. */
    struct quic_state *next;
    char *url;
    char ip[INET6_ADDRSTRLEN];
    unsigned refs, mark;
    bool short_idle, clean_close;
    atomic_bool dead, established;
    atomic_uint idle_ms;
    pthread_mutex_t io;
    uint64_t started;
    unsigned connect_ms;
    bool http_bound, stateless_reset, random_failed;
};
struct quic_counters quic_counters;
bool quic_diagnostics(void) {
    const char *enabled=getenv("SDM_QUIC_DIAGNOSTICS");
    return enabled && !strcmp(enabled,"1");
}

/* Diagnostic table owns its keys. No pointers into a stream, profile or
 * connection survive the call. Only socket-timed samples train the budget. */
static pthread_mutex_t late_lock=PTHREAD_MUTEX_INITIALIZER;
static struct late_entry {
    char *url;
    uint16_t type;
    uint64_t updated;
    struct late_stats stats;
} history[32];

static struct late_entry *lookup_late(const char *url,uint16_t type,bool create) {
    struct late_entry *oldest=history;
    for (size_t i=0;i<sizeof(history)/sizeof(*history);i++) {
        struct late_entry *e=history+i;
        if (!e->url) { oldest=e; break; }
        if (e->type==type && !strcmp(e->url,url)) return e;
        if (e->updated<oldest->updated) oldest=e;
    }
    if (!create) return NULL;
    char *key=strdup(url);
    if (!key) return NULL;
    free(oldest->url);
    *oldest=(struct late_entry){.url=key,.type=type};
    return oldest;
}
unsigned quic_reserve(const char *url,uint16_t type,uint64_t now) {
    if (!quic_learns(type) || !atomic_load(&quic_counters.late)) return 0;
    pthread_mutex_lock(&late_lock);
    struct late_entry *e=lookup_late(url,type,false);
    unsigned ms=e ? late_window(&e->stats,now) : 0;
    pthread_mutex_unlock(&late_lock);
    return ms;
}
void quic_history(void (*emit)(void *,const char *,uint16_t,const struct late_stats *),void *arg) {
    pthread_mutex_lock(&late_lock);
    for (size_t i=0;i<sizeof(history)/sizeof(*history) && history[i].url;i++)
        emit(arg,history[i].url,history[i].type,&history[i].stats);
    pthread_mutex_unlock(&late_lock);
}
static void note_late(const char *url,const struct stream_request *r,bool complete,unsigned lag) {
    uint64_t now=dns_now_ms();
    pthread_mutex_lock(&late_lock);
    struct late_entry *e=lookup_late(url,r->qtype,!complete);
    if (e && (!complete || e->stats.late<e->stats.observed)) {
        struct late_stats *s=&e->stats;
        e->updated=now;
        if (!complete) s->observed++;
        else {
            s->late++;
            s->bins[lag<=50 ? 0 : lag<=100 ? 1 : lag<=200 ? 2 : lag<=500 ? 3 : lag<=1000 ? 4 : 5]++;
            if (!r->arrived) s->estimated++;
            else if (quic_learns(r->qtype)) {
                unsigned ms=r->elapsed+lag+50;
                if (ms>ATTEMPT_CAP_MS) ms=ATTEMPT_CAP_MS;
                if (ms>=late_window(s,now)) {
                    s->reserve=ms;
                    s->until=now+REPLY_HOLD_S*1000+LATE_FADE_MS; /* hold 30 seconds, then fade for 90 */
                }
            }
        }
    }
    pthread_mutex_unlock(&late_lock);
}

/* ngtcp2 1.27 emits one JSON-SEQ record per callback. Inspect outgoing
 * STREAM offsets in place. Never store packet contents or count ACK/PING
 * and control-only packets as retransmissions of a DNS request. */
static const char *field(const char *p,const char *end,const char *key,uint64_t *out) {
    size_t n=strlen(key);
    if ((size_t)(end-p)<=n || memcmp(p,key,n)) return NULL;
    p+=n;
    if (*p<'0' || *p>'9') return NULL;
    *out=0;
    while (p<end && *p>='0' && *p<='9') *out=*out*10+(*p++-'0');
    return p;
}
static void packet_log(void *user,uint32_t flags,const void *data,size_t size) {
    (void)flags;
    if (!size) return;
    struct quic_state *state=user;
    const char *p=data,*end=p+size;
    static const char sent[]="\"quic:packet_sent\"";
    static const char stream[]="\"frame_type\":\"stream\",\"raw\":{\"length\":";
    bool outgoing=false;
    while ((size_t)(end-p)>=sizeof(sent)-1) {
        if (!outgoing && !memcmp(p,sent,sizeof(sent)-1)) outgoing=true;
        if (outgoing && (size_t)(end-p)>=sizeof(stream)-1 && !memcmp(p,stream,sizeof(stream)-1)) {
            uint64_t id,offset,length;
            p=field(p,end,stream,&length);
            if (!p) break;
            p=field(p,end,"},\"stream_id\":",&id);
            if (!p) break;
            p=field(p,end,",\"offset\":",&offset);
            if (!p) break;
            for (struct stream_request *r=state->requests;r;r=r->next) {
                if ((uint64_t)r->id!=id || !length) continue;
                if (offset<r->sent_end) {
                    r->retransmits++;
                    atomic_fetch_add(&quic_counters.retransmits,1);
                }
                if (offset+length>r->sent_end) r->sent_end=offset+length;
                break;
            }
        } else p++;
    }
}
static pthread_mutex_t index_lock=PTHREAD_MUTEX_INITIALIZER;
static struct quic_state *sessions;

unsigned quic_idle_ms(const void *opaque) {
    const struct quic_state *state=opaque;
    return state->dead ? 0 : atomic_load(&state->idle_ms);
}
/* Stateless resets also enter DRAINING without a CONNECTION_CLOSE code. */
static int on_reset(ngtcp2_conn *conn,const ngtcp2_pkt_stateless_reset2 *packet,void *user) {
    (void)conn; (void)packet;
    ((struct quic_state *)user)->stateless_reset=true;
    return 0;
}
static uint64_t timestamp(void) { return dns_now_ms()*NGTCP2_MILLISECONDS; }
static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *reference) {
    struct quic_state *state=reference->user_data;
    return state->conn;
}
static void random_bytes(uint8_t *data,size_t size,const ngtcp2_rand_ctx *ctx) {
    struct quic_state *state=ctx->native_handle;
    if (RAND_bytes(data,(int)size)!=1) {
        /* The callback cannot return an error. Discard its caller's result
         * before exposing the connection or sending a packet. */
        memset(data,0,size);
        state->random_failed=true;
    }
}
static int connection_id(ngtcp2_conn *conn,ngtcp2_cid *cid,uint8_t *token,size_t size,void *user) {
    (void)conn; (void)user;
    if (RAND_bytes(cid->data,(int)size)!=1 ||
        RAND_bytes(token,NGTCP2_STATELESS_RESET_TOKENLEN)!=1) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen=size; return 0;
}
int stream_append(struct stream_request *request,const uint8_t *data,size_t size,size_t limit) {
    if (request->released && request->complete) return size ? -1 : 0;
    if (request->rx_size>limit || size>limit-request->rx_size) return -1;
    size_t needed=request->rx_size+size;
    if (needed>request->rx_capacity) {
        size_t capacity=needed<512 ? 512 : needed;
        void *buffer=realloc(request->rx,capacity);
        if (!buffer) return -1;
        request->rx=buffer; request->rx_capacity=capacity;
    }
    if (size) memcpy(request->rx+request->rx_size,data,size);
    request->rx_size+=size;
    return 0;
}
static int receive_stream(ngtcp2_conn *conn,uint32_t flags,int64_t id,uint64_t offset,
                          const uint8_t *data,size_t size,void *user,void *stream_user) {
    struct quic_state *state=user;
    bool fin=(flags&NGTCP2_STREAM_DATA_FLAG_FIN)!=0;
    if (state->http) {
        nghttp3_ssize consumed=nghttp3_conn_read_stream2(state->http,id,data,size,fin,timestamp());
        if (consumed<0 || ngtcp2_conn_extend_max_stream_offset(conn,id,(uint64_t)consumed))
            return NGTCP2_ERR_CALLBACK_FAILURE;
        ngtcp2_conn_extend_max_offset(conn,(uint64_t)consumed);
        return 0;
    }
    struct stream_request *request=stream_user;
    if (!request || id!=request->id || offset!=request->rx_size ||
        stream_append(request,data,size,DNS_MAX_PACKET+2)) return NGTCP2_ERR_CALLBACK_FAILURE;
    ngtcp2_conn_extend_max_stream_offset(conn,id,size);
    ngtcp2_conn_extend_max_offset(conn,size);
    if (fin) request->complete=true;
    return 0;
}
static int stream_closed(ngtcp2_conn *conn,uint32_t flags,int64_t id,uint64_t error,
                         void *user,void *stream_user) {
    (void)conn;
    struct quic_state *state=user;
    if (state->http) {
        if (!(flags&NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET)) error=NGHTTP3_H3_NO_ERROR;
        int rc=nghttp3_conn_close_stream(state->http,id,error);
        if (rc && rc!=NGHTTP3_ERR_STREAM_NOT_FOUND) return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    struct stream_request *request=stream_user;
    if (request) request->closed=true;
    return 0;
}
static int stream_acked(ngtcp2_conn *conn,int64_t id,uint64_t offset,uint64_t size,
                        void *user,void *stream_user) {
    (void)conn; (void)offset; (void)stream_user;
    struct quic_state *state=user;
    return nghttp3_conn_add_ack_offset(state->http,id,size) ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
static int stream_unblocked(ngtcp2_conn *conn,int64_t id,uint64_t maximum,void *user,void *stream_user) {
    (void)conn; (void)maximum; (void)stream_user;
    struct quic_state *state=user;
    return nghttp3_conn_unblock_stream(state->http,id) ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
static int stream_reset(ngtcp2_conn *conn,int64_t id,uint64_t final_size,uint64_t error,
                         void *user,void *stream_user) {
    (void)conn; (void)final_size; (void)error;
    struct quic_state *state=user;
    struct stream_request *request=stream_user;
    if (request) request->rejected=true;
    return state->http && nghttp3_conn_shutdown_stream_read(state->http,id) ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
static int handshake_completed(ngtcp2_conn *conn,void *user) {
    (void)conn;
    struct quic_state *state=user;
    const unsigned char *alpn=NULL;
    unsigned length=0;
    SSL_get0_alpn_selected(state->ssl,&alpn,&length);
    const char *expected=state->http ? "h3" : "doq";
    size_t expected_length=strlen(expected);
    if (length!=expected_length || memcmp(alpn,expected,length)) return NGTCP2_ERR_CALLBACK_FAILURE;
    state->connect_ms=(unsigned)(dns_now_ms()-state->started);
    const ngtcp2_transport_params *remote=ngtcp2_conn_get_remote_transport_params2(conn);
    if (remote && remote->max_idle_timeout && remote->max_idle_timeout<30*NGTCP2_SECONDS)
        state->idle_ms=(unsigned)(remote->max_idle_timeout/NGTCP2_MILLISECONDS);
    state->established=true;
    return 0;
}
static void collect_requests(struct quic_state *state) {
    struct stream_request **cursor=&state->requests;
    while (*cursor) {
        struct stream_request *request=*cursor;
        if (request->late_since) {
            uint64_t lag=dns_now_ms()-request->late_since;
            if (request->complete || request->closed || lag>=1500) {
                size_t prefix=state->http ? 0 : 2;
                if (request->complete && !request->rejected && request->rx_size>=12+prefix &&
                    (prefix ? dns_u16(request->rx)==request->rx_size-prefix :
                              request->status==200 && request->dns_content) &&
                    matching_response(request->tx+prefix,request->tx_size-prefix,
                                      request->rx+prefix,request->rx_size-prefix)) {
                    if (request->arrived) lag=request->arrived-request->late_since;
                    note_late(state->url,request,true,(unsigned)lag);
                    atomic_fetch_add(&quic_counters.late,1);
                    atomic_store(&quic_counters.last_lag_ms,(unsigned)lag);
                } else if (!request->closed) {
                    if (state->http) {
                        nghttp3_conn_shutdown_stream_write(state->http,request->id);
                        nghttp3_conn_shutdown_stream_read(state->http,request->id);
                    }
                    ngtcp2_conn_shutdown_stream(state->conn,0,request->id,
                        state->http ? NGHTTP3_H3_REQUEST_CANCELLED : 3);
                }
                state->observing--;
                request->late_since=0;
            }
        }
        if (request==state->active || !request->released || !request->closed) {
            cursor=&request->next;
            continue;
        }
        *cursor=request->next;
        free(request->tx); free(request->rx); free(request);
        state->pending--;
    }
}
void quic_close(void *opaque) {
    struct quic_state *state=opaque;
    if (!state) return;
    if (state->url) {
        pthread_mutex_lock(&index_lock);
        if (--state->refs) { pthread_mutex_unlock(&index_lock); return; }
        struct quic_state **p=&sessions;
        while (*p!=state) p=&(*p)->next;
        *p=state->next;
        pthread_mutex_unlock(&index_lock);
        free(state->url);
    }
    pthread_mutex_destroy(&state->io);
    if (state->http) nghttp3_conn_del(state->http);
    /* SSL_free can call the QUIC crypto-data release callback. */
    if (state->ssl) SSL_set_app_data(state->ssl,NULL);
    if (state->conn) ngtcp2_conn_del(state->conn);
    SSL_free(state->ssl);
    if (state->crypto) ngtcp2_crypto_ossl_ctx_del(state->crypto);
    if (state->fd>=0) close(state->fd);
    struct stream_request *request=state->requests;
    while (request) {
        struct stream_request *next=request->next;
        free(request->tx); free(request->rx); free(request);
        request=next;
    }
    free(state);
}
static struct quic_state *create_connection(struct upstream *server,const char *ip) {
    struct quic_state *state=calloc(1,sizeof(*state));
    if (!state) return NULL;
    if (pthread_mutex_init(&state->io,NULL)) { free(state); return NULL; }
    atomic_init(&state->dead,false);
    atomic_init(&state->established,false);
    atomic_init(&state->idle_ms,30000);
    state->fd=-1;
    struct addrinfo hints={0},*address=NULL;
    hints.ai_flags=AI_NUMERICHOST|AI_NUMERICSERV; hints.ai_socktype=SOCK_DGRAM;
    if (getaddrinfo(ip,server->port,&hints,&address)) goto failed;
    state->remote_size=address->ai_addrlen;
    memcpy(&state->remote,address->ai_addr,address->ai_addrlen);
    state->fd=socket(address->ai_family,SOCK_DGRAM,0);
    { /* Late-response learning needs kernel arrival times even without qlog. */
        int enabled=1;
        setsockopt(state->fd,SOL_SOCKET,SO_TIMESTAMPNS,&enabled,sizeof(enabled));
    }
    freeaddrinfo(address);
    if (dns_mark_upstream(state->fd,ip,&server->isolation_mark) ||
        fcntl(state->fd,F_SETFL,O_NONBLOCK) ||
        connect(state->fd,(struct sockaddr *)&state->remote,state->remote_size)) goto failed;
    state->local_size=sizeof(state->local);
    if (getsockname(state->fd,(struct sockaddr *)&state->local,&state->local_size)) goto failed;
    state->ssl=SSL_new(transport_tls_context());
    if (!state->ssl || ngtcp2_crypto_ossl_ctx_new(&state->crypto,state->ssl) ||
        ngtcp2_crypto_ossl_configure_client_session(state->ssl)) goto failed;
    state->reference.get_conn=get_conn; state->reference.user_data=state;
    SSL_set_app_data(state->ssl,&state->reference);
    SSL_set_connect_state(state->ssl);
    const uint8_t doq[]={3,'d','o','q'}, h3[]={2,'h','3'};
    bool http=server->protocol==DNS_DOH3;
    if (SSL_set_alpn_protos(state->ssl,http ? h3 : doq,http ? sizeof(h3) : sizeof(doq))) goto failed;
    uint8_t numeric[16];
    if (inet_pton(AF_INET,server->host,numeric)==1 || inet_pton(AF_INET6,server->host,numeric)==1) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(state->ssl),server->host)) goto failed;
    } else if (!SSL_set1_host(state->ssl,server->host) ||
               !SSL_set_tlsext_host_name(state->ssl,server->host)) goto failed;
    ngtcp2_path path={
        {(struct sockaddr *)&state->local,state->local_size},
        {(struct sockaddr *)&state->remote,state->remote_size},NULL
    };
    ngtcp2_callbacks callbacks={0};
    callbacks.client_initial=ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data=ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt=ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt=ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask=ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data=receive_stream;
    callbacks.stream_close=stream_closed;
    callbacks.recv_stateless_reset2=on_reset;
    callbacks.recv_retry=ngtcp2_crypto_recv_retry_cb;
    callbacks.rand=random_bytes;
    callbacks.get_new_connection_id=connection_id;
    callbacks.update_key=ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx=ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx=ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data=ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.version_negotiation=ngtcp2_crypto_version_negotiation_cb;
    callbacks.stream_reset=stream_reset;
    if (http) {
        callbacks.acked_stream_data_offset=stream_acked;
        callbacks.extend_max_stream_data=stream_unblocked;
    }
    ngtcp2_cid destination={0},source={0};
    destination.datalen=NGTCP2_MIN_INITIAL_DCIDLEN; source.datalen=8;
    if (RAND_bytes(destination.data,(int)destination.datalen)!=1 ||
        RAND_bytes(source.data,(int)source.datalen)!=1) goto failed;
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    if (quic_diagnostics()) settings.qlog_write=packet_log;
    settings.initial_ts=timestamp();
    settings.rand_ctx.native_handle=state;
    callbacks.handshake_completed=handshake_completed;
    settings.handshake_timeout=2*NGTCP2_SECONDS;
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local=DNS_MAX_PACKET+2;
    params.initial_max_data=2*(DNS_MAX_PACKET+2);
    if (http) {
        params.initial_max_stream_data_bidi_local=DNS_MAX_PACKET+16384;
        params.initial_max_stream_data_uni=16384;
        params.initial_max_streams_uni=4;
        params.initial_max_data=DNS_MAX_PACKET+5*16384;
    }
    params.max_idle_timeout=30*NGTCP2_SECONDS;
    params.active_connection_id_limit=2;
    if (ngtcp2_conn_client_new(&state->conn,&destination,&source,&path,NGTCP2_PROTO_VER_V1,
                              &callbacks,&settings,&params,NULL,state) || state->random_failed) goto failed;
    ngtcp2_conn_set_tls_native_handle(state->conn,state->crypto);
    if (http && http3_init(&state->http,state->conn)) goto failed;
    if (!server->short_idle) ngtcp2_conn_set_keep_alive_timeout(state->conn,10*NGTCP2_SECONDS);
    return state;
failed:
    if (ERR_peek_last_error())
        server->health.tls_error=tls_failure_capture(state->ssl,"QUIC setup",0,0,0);
    quic_close(state); return NULL;
}
/* The first packet is sent only after publication. Concurrent callers can
 * join a handshake, but never share across routes or isolation policies. */
static struct quic_state *acquire(struct upstream *s,const char *ip) {
    if (s->public_only) {
        struct quic_state *q=create_connection(s,ip);
        if (q) q->started=dns_now_ms();
        return q;
    }
    bool v6=strchr(ip,':')!=NULL;
    unsigned mark=dns_public_address(ip) ? dns_isolation_mark(v6) : 0;
    pthread_mutex_lock(&index_lock);
    unsigned connecting=0;
    for (struct quic_state *q=sessions;q;q=q->next) {
        if (q->dead || q->short_idle!=s->short_idle || strcmp(q->url,s->url)) continue;
        if (!q->established) connecting++;
        if (mark!=q->mark || strcmp(q->ip,ip)) continue;
        q->refs++;
        s->isolation_mark=q->mark;
        pthread_mutex_unlock(&index_lock);
        return q;
    }
    /* Leave room for the second family, bound simultaneous cold starts. */
    struct quic_state *q=connecting<2 ? create_connection(s,ip) : NULL;
    if (q) {
        q->url=strdup(s->url);
        if (!q->url) { quic_close(q); q=NULL; }
        else {
            q->started=dns_now_ms();
            q->refs=1;
            q->short_idle=s->short_idle;
            q->mark=s->isolation_mark;
            snprintf(q->ip,sizeof(q->ip),"%s",ip);
            q->next=sessions;
            sessions=q;
        }
    }
    pthread_mutex_unlock(&index_lock);
    return q;
}

static int write_packets(struct quic_state *state,uint64_t deadline) {
    bool flow_blocked=false;
    for (unsigned i=0;i<64;i++) {
        ngtcp2_path_storage path;
        ngtcp2_path_storage_zero(&path);
        ngtcp2_pkt_info info={0};
        uint8_t packet[1280];
        struct stream_request *request=state->active;
        ngtcp2_vec data[8];
        size_t count=0;
        int64_t id=-1;
        uint32_t flags=0;
        if (state->http && state->http_bound) {
            nghttp3_vec values[8];
            int fin=0;
            nghttp3_ssize n=nghttp3_conn_writev_stream(state->http,&id,&fin,values,8);
            if (n<0) return -1;
            count=(size_t)n;
            for (size_t j=0;j<count;j++) data[j]=(ngtcp2_vec){values[j].base,values[j].len};
            if (fin) flags=NGTCP2_WRITE_STREAM_FLAG_FIN;
        } else if (!state->http && !flow_blocked && request && request->id>=0 && request->sent<request->tx_size) {
            data[0]=(ngtcp2_vec){request->tx+request->sent,request->tx_size-request->sent};
            count=1;
            id=request->id; flags=NGTCP2_WRITE_STREAM_FLAG_FIN;
        }
        ngtcp2_ssize consumed=-1;
        ngtcp2_ssize size=ngtcp2_conn_writev_stream(state->conn,&path.path,&info,
            packet,sizeof(packet),&consumed,flags,id,data,count,timestamp());
        if (state->random_failed) return -1;
        if (size==NGTCP2_ERR_STREAM_DATA_BLOCKED && id>=0) {
            if (state->http) nghttp3_conn_block_stream(state->http,id);
            else flow_blocked=true; /* Flush control packets, then wait for peer credit. */
            continue;
        }
        if (size==NGTCP2_ERR_STREAM_SHUT_WR && id>=0) {
            if (state->http) nghttp3_conn_shutdown_stream_write(state->http,id);
            else { request->rejected=true; return 0; }
            continue;
        }
        if (size<0) return -1;
        if (state->http && consumed>=0 &&
            nghttp3_conn_add_write_offset(state->http,id,(size_t)consumed)) return -1;
        if (!state->http && consumed>0 && request) request->sent+=(size_t)consumed;
        if (!size) return 0;
        for (;;) {
            ssize_t sent=send(state->fd,packet,(size_t)size,0);
            if (sent==size) break;
            if (sent<0 && errno==EINTR) continue;
            if (sent<0 && (errno==EAGAIN || errno==EWOULDBLOCK) &&
                !state->url && !dns_wait(state->fd,POLLOUT,deadline)) continue;
            return -1;
        }
    }
    return 0;
}
static int read_packets(struct quic_state *state) {
#ifdef SDM_QUIC_FIXTURE
    extern int fixture_close;
    if (fixture_close) return fixture_close;
#endif
    uint8_t packet[65536];
    ngtcp2_path path={
        {(struct sockaddr *)&state->local,state->local_size},
        {(struct sockaddr *)&state->remote,state->remote_size},NULL
    };
    for (unsigned i=0;i<64;i++) {
        uint64_t stamp=0,queued=0;
        ssize_t size=state->observing ?
            receive_timestamped(state->fd,packet,sizeof(packet),0,NULL,NULL,&stamp,&queued) :
            recv(state->fd,packet,sizeof(packet),0);
        uint64_t received=stamp ? dns_now_ms() : 0;
        if (size<0 && errno==EINTR) continue;
        if (size<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
        if (size<=0) return -1;
        ngtcp2_pkt_info info={0};
        ERR_clear_error();
        int rc=ngtcp2_conn_read_pkt(state->conn,&path,&info,packet,(size_t)size,timestamp());
        if (state->random_failed) return -1;
        if (stamp && queued/1000<=received) {
            uint64_t at=received-queued/1000;
            for (struct stream_request *r=state->requests;r;r=r->next)
                if (r->late_since && r->complete && !r->arrived && at>=r->late_since)
                    r->arrived=at;
        }
        if (rc==NGTCP2_ERR_DRAINING && !state->stateless_reset && ngtcp2_conn_get_handshake_completed2(state->conn)) {
            const ngtcp2_ccerr *e=ngtcp2_conn_get_ccerr2(state->conn);
            if ((e->type==NGTCP2_CCERR_TYPE_TRANSPORT && e->error_code==NGTCP2_NO_ERROR) ||
                (e->type==NGTCP2_CCERR_TYPE_APPLICATION &&
                 e->error_code==(state->http ? NGHTTP3_H3_NO_ERROR : 0)))
                return UPSTREAM_PEER_CLOSED;
        }
        if (rc) return -1;
    }
    return 0;
}
void quic_maintain(struct upstream *server) {
    struct quic_state *state=server->quic;
    if (!state) return;
    pthread_mutex_lock(&state->io);
    int received=state->dead ? -1 : read_packets(state);
    if (received ||
        (ngtcp2_conn_get_expiry(state->conn)<=timestamp() &&
         ngtcp2_conn_handle_expiry(state->conn,timestamp())) ||
        write_packets(state,dns_now_ms()+20)) {
        if (received==UPSTREAM_PEER_CLOSED) state->clean_close=true;
        state->dead=true;
        pthread_mutex_unlock(&state->io);
        quic_close(state); server->quic=NULL;
        return;
    }
    collect_requests(state);
    pthread_mutex_unlock(&state->io);
}
int quic_exchange(struct upstream *server,const char *ip,const uint8_t *query,size_t length,
                 uint8_t *answer,size_t *answer_length,uint64_t deadline) {
    ERR_clear_error();
    server->quic_port=0;
    server->health.connect_ms=server->health.exchange_ms=0;
    struct quic_state *state=server->quic;
    if (!state) server->quic=state=acquire(server,ip);
    if (!state) return -1;
#ifdef SDM_QUIC_FIXTURE
    /* Deterministically finish maintenance between lookup and lock acquisition. */
    extern int fixture_close;
    if (fixture_close) {
        struct upstream idle=*server;
        idle.quic=acquire(server,ip);
        if (idle.quic!=state) abort();
        quic_maintain(&idle);
        fixture_close=0;
    }
#endif
    pthread_mutex_lock(&state->io);
    if (state->dead || state->pending>=64 ||
        (ngtcp2_conn_get_expiry(state->conn)<=timestamp() &&
         ngtcp2_conn_handle_expiry(state->conn,timestamp()))) {
        /* A clean close can win the race with acquire(). No stream was
         * opened. Use the transport's existing one-retry deadline policy. */
        int reason=state->clean_close ? UPSTREAM_PEER_CLOSED : -1;
        state->dead=true;
        pthread_mutex_unlock(&state->io);
        quic_close(state); server->quic=NULL;
        return reason;
    }
    server->quic_port=ntohs(state->local.ss_family==AF_INET ?
        ((struct sockaddr_in *)&state->local)->sin_port : ((struct sockaddr_in6 *)&state->local)->sin6_port);
    bool handshaking=!ngtcp2_conn_get_handshake_completed2(state->conn);
    ngtcp2_conn_info before;
    ngtcp2_conn_get_conn_info2(state->conn,&before);
    uint64_t began=dns_now_ms();
    uint64_t setup_end=server->reserve_reply ? quic_setup_deadline(began,deadline) : deadline;
    server->health.reused=!handshaking;
    /* Each continuation needs an independent epoll registration. */
    int input=state->url ? dup(state->fd) : state->fd;
    if (input<0) { pthread_mutex_unlock(&state->io); return -1; }
    struct stream_request *request=calloc(1,sizeof(*request));
    if (!request) goto no_request;
    size_t frame=state->http ? 0 : 2;
    request->tx=malloc(length+frame);
    if (!request->tx) { free(request); goto no_request; }
    request->id=-1; request->tx_size=length+frame;
    if (frame) dns_put16(request->tx,(uint16_t)length);
    memcpy(request->tx+frame,query,length);
    dns_put16(request->tx+frame,0);
    request->next=state->requests; state->requests=request;
    state->pending++;
    bool peer_closed=false;
    while (!request->complete && !request->rejected && !request->closed && dns_now_ms()<deadline && !dns_cancelled()) {
        uint64_t phase_end=state->established ? deadline : setup_end;
        if (dns_now_ms()>=phase_end) {
            server->health.timed_out=true;
            break;
        }
        if (state->http && !state->http_bound && ngtcp2_conn_get_streams_uni_left2(state->conn)>=3) {
            if (http3_bind(state->http,state->conn)) goto failed;
            state->http_bound=true;
        }
        if (request->id<0 && (!state->http || state->http_bound)) {
            int result=ngtcp2_conn_open_bidi_stream(state->conn,&request->id,request);
            if (result && result!=NGTCP2_ERR_STREAM_ID_BLOCKED) goto failed;
            if (!result && state->http && http3_submit(state->http,request,server)) goto failed;
        }
        state->active=request;
        int sent=write_packets(state,phase_end);
        state->active=NULL;
        if (sent) goto failed;
        uint64_t now=timestamp(),expiry=ngtcp2_conn_get_expiry(state->conn);
        if (expiry<=now) {
            if (ngtcp2_conn_handle_expiry(state->conn,now)) goto failed;
            continue;
        }
        uint64_t wait=(expiry-now)/NGTCP2_MILLISECONDS;
        if (wait>50) wait=50;
        uint64_t current=dns_now_ms();
        if (current>=phase_end) {
            server->health.timed_out=true;
            break;
        }
        uint64_t remaining=phase_end-current;
        if (wait>remaining) wait=remaining;
        /* A sibling may drain our datagram. Recheck stream flags even if
         * the socket is no longer readable. Never suspend holding io. */
        if (state->url && wait>8) wait=8;
        struct pollfd fd={input,POLLIN,0};
        pthread_mutex_unlock(&state->io);
        int ready=dns_poll(&fd,1,(int)dns_wait_slice(current,wait));
        int poll_error=errno;
        pthread_mutex_lock(&state->io);
        if (state->dead) {
            if (request->complete) { peer_closed=true; break; }
            goto failed;
        }
        if (ready<0 && poll_error!=EINTR) goto failed;
        if (ready>0) {
            int rc=read_packets(state);
            if (rc==UPSTREAM_PEER_CLOSED) {
                peer_closed=true;
                state->clean_close=true;
                if (!request->complete && !request->rejected && !request->closed) {
                    if (request->status>=400) goto failed;
                    state->dead=true;
                    request->released=true;
                    if (state->url) close(input);
                    pthread_mutex_unlock(&state->io);
                    quic_close(state);
                    server->quic=NULL;
                    return UPSTREAM_PEER_CLOSED;
                }
                break;
            }
            if (rc) goto failed;
        }
        collect_requests(state);
    }
    ngtcp2_conn_info after;
    ngtcp2_conn_get_conn_info2(state->conn,&after);
    struct dns_question question;
    server->health.wire=(struct quic_sample){
        .measured=true,.ipv6=state->remote.ss_family==AF_INET6,
        .type=dns_question(query,length,&question) ? 0 : question.type,
        .rtt_ms=after.latest_rtt && after.latest_rtt!=UINT64_MAX ?
            (unsigned)((after.smoothed_rtt+NGTCP2_MILLISECONDS-1)/NGTCP2_MILLISECONDS) : 0,
        .lost=(unsigned)(after.pkt_lost-before.pkt_lost),
        .retransmits=request->retransmits
    };
    if (!request->complete && !request->rejected && !request->closed) {
        /* Expiry of one stream must not abort the other streams. */
        if (state->url) {
            /* Keep only the library-owned stream, never the caller or its
             * answer. The next IO/maintenance pass drains it without waiting. */
            if (state->observing<4 && !handshaking && request->id>=0 &&
                dns_now_ms()>=deadline && !dns_cancelled() && (quic_diagnostics() ||
                quic_learns(server->health.wire.type))) {
                request->released=true;
                request->late_since=dns_now_ms();
                request->qtype=server->health.wire.type;
                request->elapsed=(unsigned)(request->late_since-began);
                note_late(state->url,request,false,0);
                state->observing++;
                atomic_fetch_add(&quic_counters.observed,1);
                server->health.exchange_ms=(unsigned)(request->late_since-began);
                server->health.timed_out=true;
                close(input);
                pthread_mutex_unlock(&state->io);
                return -1;
            }
            if (request->id<0) request->closed=true;
            else {
                uint64_t error=state->http ? NGHTTP3_H3_REQUEST_CANCELLED : 3;
                if (state->http) {
                    nghttp3_conn_shutdown_stream_write(state->http,request->id);
                    if (nghttp3_conn_shutdown_stream_read(state->http,request->id)) goto failed;
                }
                if (ngtcp2_conn_shutdown_stream(state->conn,0,request->id,error)) goto failed;
            }
            request->released=true;
            unsigned elapsed=(unsigned)(dns_now_ms()-began);
            server->health.connect_ms=handshaking ? (state->connect_ms && state->connect_ms<elapsed ? state->connect_ms : elapsed) : 0;
            server->health.exchange_ms=elapsed-server->health.connect_ms;
            collect_requests(state);
            goto no_request;
        }
        goto failed;
    }
    int result=0;
    if (!request->complete || (!frame && request->status>=300)) {
        result=UPSTREAM_STREAM_REJECTED;
        *answer_length=0;
    } else {
        if (request->rx_size<12+frame ||
            (frame && dns_u16(request->rx)!=request->rx_size-frame) ||
            (!frame && (request->status!=200 || !request->dns_content)) ||
            dns_u16(request->rx+frame)!=0) goto failed;
        *answer_length=request->rx_size-frame;
        memcpy(answer,request->rx+frame,*answer_length);
        dns_put16(answer,dns_u16(query));
    }
    unsigned duration=(unsigned)(dns_now_ms()-began);
    if (handshaking) server->health.connect_ms=state->connect_ms<duration ? state->connect_ms : duration;
    server->health.exchange_ms=duration>server->health.connect_ms ? duration-server->health.connect_ms : 0;
    /* FIN/end_stream has delivered the complete body. Keep its size and TX
     * until the stream closes, but the caller already owns the response. */
    if (request->complete) {
        free(request->rx); request->rx=NULL; request->rx_capacity=0;
    }
    request->released=true;
    if (state->url) close(input);
    if (!peer_closed) {
        if (!write_packets(state,deadline)) {
            collect_requests(state);
            pthread_mutex_unlock(&state->io);
            return result;
        }
    }
    /* A failed final ACK invalidates the connection, not the completed reply. */
    state->dead=true;
    pthread_mutex_unlock(&state->io);
    quic_close(state);
    server->quic=NULL;
    return result;
failed:
    {
        unsigned elapsed=(unsigned)(dns_now_ms()-began);
        server->health.connect_ms=handshaking ? (state->connect_ms ? state->connect_ms : elapsed) : 0;
        server->health.exchange_ms=elapsed>server->health.connect_ms ? elapsed-server->health.connect_ms : 0;
        struct tls_failure f=tls_failure_capture(state->ssl,handshaking ? "QUIC handshake" : "QUIC",
                                                0,0,ngtcp2_conn_get_tls_alert2(state->conn));
        if (f.stage) server->health.tls_error=f;
        server->health.certificate_error|=f.verify!=X509_V_OK;
    }
    state->dead=true;
    request->released=true;
no_request:
    if (state->url) close(input);
    pthread_mutex_unlock(&state->io);
    quic_close(state); server->quic=NULL; return -1;
}
