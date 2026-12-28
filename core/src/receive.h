/* SPDX-License-Identifier: MIT */
#ifndef SDM_RECEIVE_H
#define SDM_RECEIVE_H
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
static inline ssize_t receive_timestamped(int fd,void *buf,size_t size,int flags,
                                   struct sockaddr_storage *peer,socklen_t *peer_size,uint64_t *received_us,uint64_t *socket_us) {
    struct iovec vec={buf,size};
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(struct timespec))]; } control;
    struct msghdr msg={.msg_iov=&vec,.msg_iovlen=1,.msg_control=control.data,
                       .msg_controllen=sizeof(control.data),.msg_name=peer,.msg_namelen=peer_size ? *peer_size : 0};
    ssize_t n=recvmsg(fd,&msg,flags);
    if (n<=0) return n;
    if (peer_size) *peer_size=msg.msg_namelen;
    *received_us=0;
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    if (c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SO_TIMESTAMPNS &&
        c->cmsg_len>=CMSG_LEN(sizeof(struct timespec))) {
        struct timespec ts;
        memcpy(&ts,CMSG_DATA(c),sizeof(ts));
        uint64_t stamp=(uint64_t)ts.tv_sec*1000000+ts.tv_nsec/1000;
        struct timespec wall={0};
        clock_gettime(CLOCK_REALTIME,&wall);
        uint64_t now=(uint64_t)wall.tv_sec*1000000+wall.tv_nsec/1000;
        if (stamp && now>=stamp) {
            *received_us=stamp;
            *socket_us=now-stamp;
        }
    }
    return n;
}

#endif
