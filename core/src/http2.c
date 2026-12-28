/* SPDX-License-Identifier: MIT */
#include "http2.h"
#include <nghttp2/nghttp2.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* Only the driver touches TLS. Streams on that same event loop have
 * independent input, output, status and cancellation. */
struct exchange {
    const uint8_t *query;
    size_t remaining;
    uint8_t *answer;
    size_t used, headers;
    int32_t id;
    bool ok, dns, closed, failed;
    struct dns_task *task;
    struct upstream *server;
    struct driver *driver;
    bool takeover;
};
struct driver {
    struct driver *next;
    struct dns_task *task;
    struct upstream *server;
    nghttp2_session *session;
    struct exchange *other;
    uint64_t limit;
    bool reading;
};

static void detach(struct exchange *x) {
    if (x->driver && x->driver->other==x) x->driver->other=NULL;
    x->driver=NULL;
}

static nghttp2_ssize body(nghttp2_session *session, int32_t id, uint8_t *buf, size_t n,
                           uint32_t *flags, nghttp2_data_source *source, void *data) {
    (void)session; (void)source;
    (void)data;
    struct exchange *x=nghttp2_session_get_stream_user_data(session,id);
    if (!x) return 0;
    if (id!=x->id) return NGHTTP2_ERR_CALLBACK_FAILURE;
    if (n>x->remaining) n=x->remaining;
    memcpy(buf,x->query,n);
    x->query+=n;
    x->remaining-=n;
    if (!x->remaining) *flags|=NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)n;
}

static int header(nghttp2_session *session, const nghttp2_frame *frame,
                  const uint8_t *name, size_t n, const uint8_t *value, size_t len,
                  uint8_t flags, void *data) {
    int32_t id=frame->hd.stream_id;
    (void)session; (void)flags;
    (void)data;
    struct exchange *x=nghttp2_session_get_stream_user_data(session,id);
    if (!x) return 0;
    if (frame->hd.type!=NGHTTP2_HEADERS) return 0;
    x->headers+=n+len+32;
    if (x->headers>16384) return NGHTTP2_ERR_CALLBACK_FAILURE;
    if (n==7 && !memcmp(name,":status",7)) {
        x->ok=len==3 && !memcmp(value,"200",3);
        x->dns=false;
    } else if (n==12 && !memcmp(name,"content-type",12) && x->ok) {
        const size_t size=sizeof("application/dns-message")-1;
        x->dns=len>=size && !strncasecmp((const char *)value,"application/dns-message",size)
               && (len==size || value[size]==';');
    }
    return 0;
}

static int chunk(nghttp2_session *session, uint8_t flags, int32_t id,
                 const uint8_t *buf, size_t n, void *data) {
    (void)session; (void)flags;
    (void)data;
    struct exchange *x=nghttp2_session_get_stream_user_data(session,id);
    if (!x) return 0;
    if (id!=x->id) return 0;
    if (n>DNS_MAX_PACKET-x->used) return NGHTTP2_ERR_CALLBACK_FAILURE;
    memcpy(x->answer+x->used,buf,n);
    x->used+=n;
    return 0;
}

static int closed(nghttp2_session *session, int32_t id, uint32_t error, void *data) {
    (void)data;
    struct exchange *x=nghttp2_session_get_stream_user_data(session,id);
    if (!x) return 0;
    if (id==x->id) {
        nghttp2_session_set_stream_user_data(session,id,NULL);
        detach(x);
        x->closed=true;
        x->failed=error!=NGHTTP2_NO_ERROR;
        if (x->task && x->task!=dns_current) x->task->notify(x->task);
    }
    return 0;
}

void h2_free(SSL *tls) {
    nghttp2_session_del(SSL_get_app_data(tls));
}

static nghttp2_session *connection(SSL *tls) {
    nghttp2_session *h=SSL_get_app_data(tls);
    if (h) return h;
    nghttp2_session_callbacks *cb;
    if (nghttp2_session_callbacks_new(&cb)) return NULL;
    nghttp2_session_callbacks_set_on_header_callback(cb,header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb,chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb,closed);
    int rc=nghttp2_session_client_new(&h,cb,NULL);
    nghttp2_session_callbacks_del(cb);
    if (rc) return NULL;
    const nghttp2_settings_entry settings[]={
        {NGHTTP2_SETTINGS_ENABLE_PUSH,0},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE,16384}
    };
    if (nghttp2_submit_settings(h,NGHTTP2_FLAG_NONE,settings,2) || !SSL_set_app_data(tls,h)) {
        nghttp2_session_del(h);
        return NULL;
    }
    return h;
}

#define NV(k,v) {(uint8_t *)(k),(uint8_t *)(v),sizeof(k)-1,strlen(v),NGHTTP2_NV_FLAG_NONE}
int h2_exchange(struct upstream *s, const uint8_t *query, size_t size,
                uint8_t *answer, size_t *length, uint64_t deadline) {
    nghttp2_session *h=connection(s->tls);
    if (!h || !nghttp2_session_check_request_allowed(h)) return -1;
    char authority[sizeof(s->host)+sizeof(s->port)+4], count[24];
    snprintf(authority,sizeof(authority),strchr(s->host,':') ? "[%s]:%s" : "%s:%s",s->host,s->port);
    snprintf(count,sizeof(count),"%zu",size);
    const nghttp2_nv headers[]={
        NV(":method","POST"), NV(":scheme","https"), NV(":authority",authority), NV(":path",upstream_path(s)),
        NV("accept","application/dns-message"), NV("content-type","application/dns-message"),
        NV("content-length",count)
    };
    struct exchange x={.query=query,.remaining=size,.answer=answer,.task=dns_current,.server=s};
    nghttp2_data_provider2 provider={.read_callback=body};
    static _Thread_local struct driver *drivers;
    struct driver own={.task=dns_current,.server=s,.session=h,.limit=deadline};
    int result=-1;
    for (struct driver *d=drivers;dns_current && d;d=d->next) {
        struct upstream *peer=d->server;
        if (!d->reading || d->other || d->task->scope!=dns_current->scope ||
            d->limit>deadline || d->limit<=dns_now_ms()+10 ||
            peer->public_only!=s->public_only || peer->isolation_mark!=s->isolation_mark ||
            strcmp(peer->url,s->url) || strcmp(peer->addresses[0],s->addresses[0]) ||
            !nghttp2_session_check_request_allowed(d->session)) continue;
        x.id=nghttp2_submit_request2(d->session,NULL,headers,sizeof(headers)/sizeof(*headers),&provider,&x);
        if (x.id<=0) continue;
        d->other=&x;
        x.driver=d;
        d->task->flush=true;
        d->task->notify(d->task);
        break;
    }
    if (x.driver) {
        while (!x.closed && !x.takeover && !dns_cancelled()) {
            uint64_t now=dns_now_ms();
            if (now>=deadline) break;
            uint64_t slice=dns_wait_slice(now,deadline-now);
            if (x.closed || x.takeover) break;
            dns_poll(NULL,0,(int)(slice>10000 ? 10000 : slice));
            if (dns_current && dns_current->flush) dns_current->flush=false;
        }
        if (x.takeover) {
            own.session=h=SSL_get_app_data(s->tls);
            goto drive;
        }
        /* Cancel only our own stream, while still attached to its driver. */
        if (!x.closed && x.driver && x.driver->other==&x) {
            struct driver *d=x.driver;
            nghttp2_session_set_stream_user_data(d->session,x.id,NULL);
            detach(&x);
            nghttp2_submit_rst_stream(d->session,NGHTTP2_FLAG_NONE,x.id,NGHTTP2_CANCEL);
            if (d->reading) {
                d->task->flush=true;
                d->task->notify(d->task);
            }
            return -1;
        }
        goto status;
    }
    x.id=nghttp2_submit_request2(h,NULL,headers,sizeof(headers)/sizeof(*headers),&provider,&x);
    bool broken=false;
drive:
    own.next=drivers;
    drivers=&own;
    while (x.id>0 && (!x.closed || own.other) && !dns_cancelled() && dns_now_ms()<deadline) {
        const uint8_t *out;
        nghttp2_ssize n=nghttp2_session_mem_send2(h,&out);
        if (n<0) { broken=true; break; }
        if (n) {
            while (n>0) {
                int sent=tls_io(s,(uint8_t *)out,n>16384 ? 16384 : (int)n,true,deadline);
                /* A partial/unsent nghttp2 buffer makes the session unsafe to
                 * hand over; fail the sibling and close through the caller. */
                if (sent<=0) { broken=true; goto done; }
                out+=sent;
                n-=sent;
            }
        } else if (!x.closed) {
            if (!nghttp2_session_want_read(h)) { broken=true; break; }
            uint8_t buf[4096];
            own.reading=dns_current!=NULL;
            int got=tls_io(s,buf,sizeof(buf),false,deadline);
            own.reading=false;
            if (dns_current && dns_current->flush) {
                dns_current->flush=false;
                if (got<0) continue;
            }
            if (got<=0) {
                if (dns_now_ms()>=deadline || dns_cancelled()) goto done;
                broken=true; goto done;
            }
            if (nghttp2_session_mem_recv2(h,buf,(size_t)got)!=got) { broken=true; goto done; }
        }
        if (own.other && own.other->closed) detach(own.other);
        if (x.closed && own.other) {
            /* The first client must not wait for a slower sibling. Both
             * tasks already have a TLS session to the same endpoint. Hand
             * the active session to the pending stream and take its idle one. */
            struct exchange *other=own.other;
            struct upstream *peer=other->server;
            SSL *idle=peer->tls;
            int fd=peer->fd;
            uint64_t last_used=peer->last_used;
            uint8_t uses=peer->ai_tls_uses;
            peer->tls=s->tls; peer->fd=s->fd;
            peer->last_used=s->last_used; peer->ai_tls_uses=s->ai_tls_uses;
            s->tls=idle; s->fd=fd;
            s->last_used=last_used; s->ai_tls_uses=uses;
            detach(other);
            other->takeover=true;
            other->task->notify(other->task);
        }
    }
done: ;
    struct driver **link=&drivers;
    while (*link!=&own) link=&(*link)->next;
    *link=own.next;
    if (x.id>0 && !x.closed) nghttp2_session_set_stream_user_data(h,x.id,NULL);
    if (own.other && !broken) {
        /* Our own deadline expired or the operation was cancelled after the
         * sibling joined this session. Cancel only this stream and hand the
         * working TLS/HTTP2 session to the sibling so its later deadline holds. */
        struct exchange *other=own.other;
        struct upstream *peer=other->server;
        if (x.id>0 && !x.closed)
            nghttp2_submit_rst_stream(h,NGHTTP2_FLAG_NONE,x.id,NGHTTP2_CANCEL);
        SSL *idle=peer->tls; int fd=peer->fd;
        uint64_t last_used=peer->last_used; uint8_t uses=peer->ai_tls_uses;
        peer->tls=s->tls; peer->fd=s->fd;
        peer->last_used=s->last_used; peer->ai_tls_uses=s->ai_tls_uses;
        s->tls=idle; s->fd=fd;
        s->last_used=last_used; s->ai_tls_uses=uses;
        detach(other);
        other->takeover=true;
        other->task->notify(other->task);
    } else if (own.other) {
        struct exchange *other=own.other;
        nghttp2_session_set_stream_user_data(h,other->id,NULL);
        detach(other);
        other->failed=other->closed=true;
        other->task->notify(other->task);
        return -1;
    }
status:
    if (x.closed && !x.failed) {
        if (!x.ok) result=DOH_HTTP_ERROR;
        else if (x.dns && x.used>=12) {
            *length=x.used;
            result=0;
        }
    }
    return result;
}
