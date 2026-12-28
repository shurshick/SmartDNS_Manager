/* SPDX-License-Identifier: MIT */
#include "../src/http3.h"
#include <assert.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdio.h>
#include <unistd.h>

/* Fault injection in the two transport translation units, only in this test executable. The two initial
 * 8-byte CIDs precede ngtcp2's map seed in the pinned library. */
int fixture_close;
static unsigned fail_at,calls;
int fixture_rand_bytes(unsigned char *out,int size) {
    if (size==8 && ++calls==fail_at) return 0;
    return RAND_bytes(out,size);
}
int main(void) {
    assert(!transport_init(NULL));
    nghttp3_conn *http=NULL;
    assert(family_delay(100,300)==66 && family_delay(100,1100)==200);
    assert(family_delay(100,99)==0 && quic_setup_deadline(100,99)==99);
    assert(quic_setup_deadline(100,500)==400 && quic_setup_deadline(100,1100)==950);
    struct reply_window a={0},aaaa={0};
    reply_sample(&a,60,false,1000);
    reply_sample(&aaaa,320,false,1000);
    assert(a.mean==60 && !a.reserve && aaaa.mean==320 && aaaa.reserve==400);
    reply_sample(&aaaa,350,true,2000);
    assert(aaaa.mean==320 && aaaa.reserve==500 && aaaa.until==33);
    reply_sample(&aaaa,60,false,3000);
    assert(aaaa.reserve==500 && aaaa.mean==255);
    assert(warm_window(0,3000,300)==350 && warm_window(500,3000,300)==500);
    assert(warm_window(500,470,235)==220 && warm_window(500,200,100)==100);
    assert(warm_window(750,1000,500)==750 && warm_window(750,800,400)==550);
    fail_at=1;
    assert(http3_init(&http,NULL)!=0 && !http && calls==1);
    fail_at=0;
    assert(!http3_init(&http,NULL) && http);
    nghttp3_conn_del(http);

    int fd=socket(AF_INET,SOCK_DGRAM,0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t len=sizeof(addr);
    assert(fd>=0 && !bind(fd,(struct sockaddr *)&addr,len));
    assert(!getsockname(fd,(struct sockaddr *)&addr,&len));
    char url[64];
    snprintf(url,sizeof(url),"quic://127.0.0.1:%u",ntohs(addr.sin_port));
    struct upstream s;
    assert(!upstream_init(&s,url));
    uint8_t q[512],answer[DNS_MAX_PACKET],packet[1500];
    size_t n=dns_make_question(q,"example.org",1,1),answer_size=0;
    calls=0;
    for (int i=0;i<2;i++) {
        fixture_close=i ? -1 : UPSTREAM_PEER_CLOSED;
        int expected=fixture_close;
        assert(quic_exchange(&s,"127.0.0.1",q,n,answer,&answer_size,dns_now_ms()+150)==expected);
        assert(!fixture_close && !s.quic && recv(fd,packet,sizeof(packet),MSG_DONTWAIT)<0);
    }
    calls=0;
    fail_at=3;
    assert(n && quic_exchange(&s,"127.0.0.1",q,n,answer,&answer_size,dns_now_ms()+150)<0);
    assert(calls>=fail_at && !s.quic && recv(fd,packet,sizeof(packet),MSG_DONTWAIT)<0);
    calls=fail_at=0;
    assert(quic_exchange(&s,"127.0.0.1",q,n,answer,&answer_size,dns_now_ms()+150)<0);
    assert(recv(fd,packet,sizeof(packet),MSG_DONTWAIT)>0);
    upstream_free(&s);
    close(fd);
    transport_cleanup();
    return 0;
}
