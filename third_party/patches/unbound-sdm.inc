/* Only the Manager transport may contact a resolver. */
    extern size_t sdm_dnssec_exchange(unsigned char*, size_t, size_t);
    struct comm_point point;
    struct comm_reply reply;
    sldns_buffer* buf = outnet->udp_buff;
    size_t len;
    memset(&point, 0, sizeof(point));
    memset(&reply, 0, sizeof(reply));
    point.buffer = buf;
    reply.c = &point;
    reply.remote_addr = reply.client_addr = sq->addr;
    reply.remote_addrlen = reply.client_addrlen = sq->addrlen;
    sq->status = serviced_query_UDP_EDNS;
    sq->dnssec |= EDNS_DO | BIT_CD;
    serviced_encode(sq, buf, 1);
    len = sdm_dnssec_exchange(sldns_buffer_begin(buf), sldns_buffer_limit(buf),
                              sldns_buffer_capacity(buf));
    if (!len || len > sldns_buffer_capacity(buf)) goto delete;
    sldns_buffer_clear(buf);
    sldns_buffer_set_limit(buf, len);
    serviced_callbacks(sq, NETEVENT_NOERROR, &point, &reply);
    return;
