/* SPDX-License-Identifier: MIT */
#include "telemetry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SDM_CLANG_ASAN 1
#endif
#endif

static long resident_kib(void) {
    FILE *file = fopen("/proc/self/status", "r");
    if (!file) return -1;
    char line[256]; long rss = -1;
    while (fgets(line, sizeof(line), file))
        if (sscanf(line, "VmRSS: %ld", &rss) == 1) break;
    fclose(file); return rss;
}
static bool peak_counts(struct json_object *peak,int independent,int coalesced,int group) {
    return peak && json_object_object_get(peak,"coalesced") &&
        json_object_get_int(json_object_object_get(peak,"independent"))==independent &&
        json_object_get_int(json_object_object_get(peak,"coalesced"))==coalesced &&
        json_object_get_int(json_object_object_get(peak,"max_group"))==group;
}

static int counters_match(void) {
    struct telemetry quiet, logged;
    telemetry_init(&quiet);
    telemetry_init(&logged);
    logged.logging = true;
    const char *paths[] = {"hosts","cache","group","upstream","fallback","group","cache","group"};
    const unsigned types[] = {1,28,65,1,28,1,12,28};
    const unsigned codes[] = {0,3,1,2,5,0,2,2};
    for (size_t i = 0; i < sizeof(codes) / sizeof(*codes); i++) {
        uint8_t packet[512];
        const char *name = i == 5 ? "check.snapshot.smartdns.example.com" : "client.test";
        size_t size = dns_make_question(packet,name,types[i],1);
        struct dns_question q;
        if (dns_question(packet,size,&q)) return 0;
        dns_put16(packet+2,(i%2 || i==4 ? 0x8180 : 0x8080)|codes[i]);
        struct json_object *event = telemetry_event(packet,size,packet,size,paths[i],"","","","","",false,i);
        if (i==7) json_object_object_add(event,"dns_ai",json_object_new_boolean(true));
        bool joined=i==6 || i==7;
        if (joined) {
            json_object_object_add(event,"waited_for_reply",json_object_new_boolean(true));
            json_object_object_add(event,"coalesced",json_object_new_boolean(true));
            json_number(event,"coalesce_group",3);
        }
        telemetry_record(&logged,event);
        json_object_put(event);
        telemetry_count_reply(&quiet,&q,paths[i],packet,packet,size,i,i==7,NULL,joined,false,false,false,joined,joined ? 3 : 1);
    }
    int ok = quiet.used == 0 && logged.used == 7 && quiet.sequence == logged.sequence &&
        quiet.rd0_replies[0]==1 && quiet.rd0_replies[1]==1 && quiet.rd0_replies[5]==0 && quiet.rd0_replies[2]==1 &&
        !memcmp(quiet.rd0_replies,logged.rd0_replies,sizeof(quiet.rd0_replies)) && quiet.total == 7 && quiet.errors == 5 && quiet.duration == logged.duration &&
        quiet.ptr_errors==1 && quiet.ai_errors==1 && quiet.cached_ptr_errors==1 &&
        logged.ptr_errors==1 && logged.ai_errors==1 && logged.cached_ptr_errors==1 &&
        quiet.cache_shared==1 && logged.cache_shared==1 && quiet.ready_cache==1 && quiet.shared_replies==2 &&
        quiet.ready_cache==logged.ready_cache && quiet.shared_replies==logged.shared_replies &&
        quiet.cached == logged.cached && quiet.local == logged.local && quiet.remote == logged.remote &&
        !memcmp(quiet.paths,logged.paths,sizeof(quiet.paths)) && !memcmp(quiet.types,logged.types,sizeof(quiet.types));
    struct json_object *snap=telemetry_snapshot(&quiet,0,0,"","");
    struct json_object *counts=json_object_new_object();
    telemetry_counters(&quiet,counts);
    const char *fields[]={"total","errors","mean_ms"};
    for (size_t i=0;i<3;i++)
        ok=ok && json_object_equal(json_object_object_get(snap,fields[i]),json_object_object_get(counts,fields[i]));
    ok=ok && json_object_object_length(counts)==5 && json_object_object_get(counts,"minute") &&
        json_object_equal(json_object_object_get(counts,"cache"),
                          json_object_object_get(json_object_object_get(snap,"paths"),"cache"));
    json_object_put(counts);
    struct json_object *peak=json_object_array_get_idx(json_object_object_get(snap,"error_peaks"),0);
    ok=ok && peak && json_object_get_int(json_object_object_get(peak,"errors"))==5 &&
       json_object_get_int(json_object_object_get(peak,"ptr"))==1 &&
       json_object_get_int(json_object_object_get(peak,"dns_ai"))==1 &&
       json_object_get_int(json_object_object_get(peak,"total"))==7;
    struct json_object *other=telemetry_snapshot(&logged,0,0,"","");
    struct json_object *logged_peak=json_object_array_get_idx(json_object_object_get(other,"error_peaks"),0);
    ok=ok && peak_counts(peak,3,2,3) && peak_counts(logged_peak,3,2,3) &&
       json_object_is_type(json_object_object_get(peak,"failures"),json_type_array) &&
       !json_object_array_length(json_object_object_get(peak,"failures"));
    json_object_put(other);
    json_object_put(snap);
    telemetry_clear(&logged);
    return ok;
}
static bool error_burst(bool grouped) {
    struct telemetry t;
    telemetry_init(&t);
    t.logging=true;
    bool ok=true;
    for (unsigned i=0;i<8;i++) {
        struct json_object *event=json_tokener_parse(
            "{\"domain\":\"burst.test\",\"type\":\"A\",\"path\":\"upstream\","
            "\"rcode\":\"SERVFAIL\",\"upstream\":\"tls://two.test\"}");
        if (!i) json_object_object_add(event,"attempts",json_tokener_parse(
            "[{\"server\":\"tls://one.test\",\"error\":\"DNS exchange failed\",\"state\":\"failed\"},"
            "{\"server\":\"\",\"failure\":\"timeout\"},{\"state\":\"success\"},{\"state\":\"cancelled\"}]"));
        if (grouped) {
            json_number(event,"coalesce_group",8);
            if (i) json_object_object_add(event,"coalesced",json_object_new_boolean(true));
        }
        telemetry_record(&t,event);
        json_object_put(event);
        if (i==3 || i==4 || i==7) {
            struct json_object *snap=telemetry_snapshot(&t,0,0,"","");
            struct json_object *peaks=json_object_object_get(snap,"error_peaks");
            ok=ok && json_object_array_length(peaks)==(i==3 ? 0u : 1u);
            if (i==7 && ok) {
                struct json_object *peak=json_object_array_get_idx(peaks,0);
                struct json_object *expected=json_tokener_parse(grouped ?
                    "[{\"server\":\"tls://one.test\",\"reason\":\"DNS exchange failed\",\"count\":1},"
                    "{\"server\":\"tls://two.test\",\"reason\":\"timeout\",\"count\":1}]" :
                    "[{\"server\":\"tls://two.test\",\"reason\":\"SERVFAIL\",\"count\":7},"
                    "{\"server\":\"tls://one.test\",\"reason\":\"DNS exchange failed\",\"count\":1},"
                    "{\"server\":\"tls://two.test\",\"reason\":\"timeout\",\"count\":1}]");
                ok=peak_counts(peak,grouped ? 1 : 8,grouped ? 7 : 0,grouped ? 8 : 1) &&
                    json_object_get_int(json_object_object_get(peak,"errors"))==8 &&
                    json_object_equal(json_object_object_get(peak,"failures"),expected);
                json_object_put(expected);
            }
            json_object_put(snap);
        }
    }
    telemetry_clear(&t);
    return ok;
}

static bool peak_limits(void) {
    struct telemetry t;
    telemetry_init(&t);
    struct json_object *event=json_tokener_parse(
        "{\"domain\":\"burst.test\",\"type\":\"A\",\"path\":\"upstream\",\"rcode\":\"SERVFAIL\"}");
    json_number(event,"dnssec_ede",6);
    telemetry_record(&t,event);
    json_object_object_del(event,"dnssec_ede");
    json_string(event,"path","truncated_query");
    json_string(event,"rcode","FORMERR");
    telemetry_record(&t,event);
    json_string(event,"path","upstream");
    json_string(event,"rcode","REFUSED");
    for (unsigned i=0;i<8;i++) {
        char server[16];
        snprintf(server,sizeof(server),"dns%u",i<7 ? i : 6);
        json_string(event,"upstream",server);
        telemetry_record(&t,event);
    }
    json_object_object_add(event,"waited_for_reply",json_object_new_boolean(true));
    telemetry_record(&t,event);
    json_object_put(event);
    struct json_object *snap=telemetry_snapshot(&t,0,0,"","");
    struct json_object *peak=json_object_array_get_idx(json_object_object_get(snap,"error_peaks"),0);
    struct json_object *failures=json_object_object_get(peak,"failures");
    struct json_object *first=json_tokener_parse("{\"server\":\"dns6\",\"reason\":\"REFUSED\",\"count\":2}");
    bool ok=t.errors==9 && peak_counts(peak,8,1,2) && json_object_is_type(failures,json_type_array) &&
        json_object_array_length(failures)==6 &&
        json_object_equal(json_object_array_get_idx(failures,0),first);
    json_object_put(first);
    json_object_put(snap);
    telemetry_clear(&t);
    return ok;
}

static bool search_match(struct telemetry *t, const char *text, const char *path,
                         int offset, int count, const char *domain) {
    struct json_object *snapshot = telemetry_snapshot(t,1,offset,text,path);
    struct json_object *rows = json_object_object_get(snapshot,"rows");
    struct json_object *row = json_object_array_get_idx(rows,0);
    const char *found = json_object_get_string(json_object_object_get(row,"domain"));
    bool ok = json_object_get_int(json_object_object_get(snapshot,"filtered")) == count &&
        json_object_get_int(json_object_object_get(snapshot,"capacity")) == 1024 &&
        json_object_get_int(json_object_object_get(snapshot,"retained")) == (int)t->used &&
        (domain ? found && !strcmp(domain,found) : !row);
    bool filtered=*text || *path;
    struct journal_view *view=telemetry_pin(t,filtered ? 0 : (size_t)offset,filtered ? SIZE_MAX : 1);
    char *wire=view ? telemetry_journal_page(view,1,offset,text,path) : NULL;
    telemetry_unpin(view);
    struct json_object *compact=wire ? json_tokener_parse(wire) : NULL;
    ok=ok && compact && json_object_equal(rows,json_object_object_get(compact,"rows")) &&
       json_object_get_int(json_object_object_get(compact,"filtered"))==count;
    free(wire);
    json_object_put(compact);
    json_object_put(snapshot);
    return ok;
}
static bool journal_roundtrip(void) {
    struct telemetry t;
    telemetry_init(&t);
    t.logging=true;
    char large[4096];
    memset(large,'x',sizeof(large)-1);
    large[sizeof(large)-1]=0;
    for (unsigned i=0;i<2;i++) {
        struct json_object *row=json_tokener_parse(
            "{\"time\":1,\"domain\":\"check.test\",\"type\":\"A\",\"path\":\"upstream\","
            "\"diagnostic\":true,\"attempts\":[{\"server\":\"tls://resolver.test\","
            "\"state\":\"success\",\"error\":\"\",\"milliseconds\":20,\"validation\":\"secure\","
            "\"key_ms\":14,\"key_queries\":2,\"validation_wait_ms\":0,\"reused\":true}]}");
        json_string(row,"detail",i ? large : "абв \n\001\" \x1f");
        telemetry_record(&t,row);
        struct journal_view *v=telemetry_pin(&t,0,1);
        char *data=v ? telemetry_export_view(v) : NULL;
        telemetry_unpin(v);
        const char *want=json_object_to_json_string_ext(row,JSON_C_TO_STRING_PLAIN);
        bool match=data && strlen(data)==strlen(want)+2 && !memcmp(data+1,want,strlen(want));
        free(data);
        json_object_put(row);
        if (!match || !search_match(&t,"check.test","upstream",0,i+1,"check.test")) {
            telemetry_clear(&t);
            return false;
        }
    }
    telemetry_clear(&t);
    return true;
}

static bool uptime_survives_clock_jump(void) {
    struct telemetry t;
    telemetry_init(&t);
    t.started-=2*24*60*60;
    struct json_object *snap=telemetry_snapshot(&t,0,0,"","");
    struct json_object *uptime=json_object_object_get(snap,"uptime_seconds");
    bool ok=json_object_is_type(uptime,json_type_int) &&
        json_object_get_int64(uptime)>=0 && json_object_get_int64(uptime)<60;
    json_object_put(snap);
    telemetry_clear(&t);
    return ok;
}

static bool dnssec_history(void) {
    struct telemetry t;
    telemetry_init(&t);
    t.logging=true;
    struct json_object *e=json_tokener_parse(
        "{\"domain\":\"burst.test\",\"type\":\"A\",\"path\":\"upstream\",\"rcode\":\"SERVFAIL\","
        "\"local_refusal\":true,\"attempts\":[{\"server\":\"tls://one.test\",\"validation\":\"expired\","
        "\"validation_reason\":\"signature expired\"},{\"server\":\"tls://two.test\",\"failure\":\"timeout\"}]}");
    telemetry_timeout(&t);
    telemetry_record(&t,e);
    telemetry_record(&t,e);
    json_number(e,"coalesced",1);
    telemetry_record(&t,e);
    json_object_put(e);
    e=json_tokener_parse("{\"domain\":\"external.test\",\"type\":\"AAAA\",\"path\":\"upstream\","
                         "\"rcode\":\"SERVFAIL\",\"dnssec_ede\":6,\"upstream\":\"tls://two.test\"}");
    telemetry_record(&t,e);
    json_object_object_del(e,"dnssec_ede");
    telemetry_record(&t,e);
    json_string(e,"rcode","NOERROR");
    for (unsigned i=0;i<1100;i++) telemetry_record(&t,e);
    json_object_put(e);
    if (!telemetry_resize(&t,2048)) return false;
    struct json_object *s=telemetry_snapshot(&t,1,0,"","");
    struct json_object *h=json_object_array_get_idx(json_object_object_get(s,"dnssec_history"),0);
    struct json_object *examples=json_object_object_get(h,"examples");
    struct json_object *first=json_object_array_get_idx(examples,0);
    struct json_object *errors=json_object_object_get(s,"recent_errors");
    bool ok=errors && json_object_array_length(errors)==5 &&
        !strcmp(json_object_get_string(json_object_object_get(json_object_array_get_idx(errors,0),"domain")),"external.test") &&
        t.servfail==5 && t.errors==1 && t.dnssec_refusals==4 && t.dnssec_ede==1 &&
        t.dnssec_joined==1 && t.dnssec_repeats==1 &&
        json_object_get_int(json_object_object_get(s,"dnssec_primary"))==2 &&
        json_object_get_int(json_object_object_get(s,"servfail_other"))==1 &&
        json_object_get_int(json_object_object_get(first,"count"))==2 &&
        !strcmp(json_object_get_string(json_object_object_get(first,"result")),"timeout") &&
        !strcmp(json_object_get_string(json_object_object_get(first,"reason")),"signature expired");
    json_object_put(s);
    telemetry_clear(&t);
    return ok && !t.recent_errors && !t.refusals && t.dnssec_refusals==4;
}

int main(void) {
    if (!dnssec_history()) return 13;
    if (!uptime_survives_clock_jump()) {
        fprintf(stderr,"DNS uptime changed after a wall clock jump\n");
        return 13;
    }
    if (!journal_roundtrip()) return 11;
    if (!counters_match()) return 4;
    if (!error_burst(true) || !error_burst(false) || !peak_limits()) return 12;
    struct telemetry t;
    telemetry_init(&t);
    t.logging = true;
    for (unsigned i = 0; i <= DNS_JOURNAL_CAPACITY; i++) {
        struct json_object *event = json_object_new_object();
        char domain[64]; snprintf(domain, sizeof(domain), "domain-%u.test", i);
        json_string(event,"domain",domain); json_string(event,"peer","192.168.1.1");
        json_string(event,"path","cache"); json_string(event,"rcode","NOERROR");
        json_string(event,"type","A");
        struct json_object *answers = json_object_new_array();
        json_object_object_add(event,"answers",answers);
        json_object_array_add(answers,json_object_new_string("192.0.2.25"));
        if (i == 1 || i == DNS_JOURNAL_CAPACITY) {
            json_object_array_add(answers,json_object_new_string("CNAME cdn-alias.test"));
            json_object_array_add(answers,json_object_new_string("2001:db8::a"));
        }
        telemetry_record(&t,event); json_object_put(event);
    }
    if (t.used!=1024 || !search_match(&t,"domain-0.test","",0,0,NULL) ||
        !search_match(&t,"DOMAIN-1.TEST","",0,1,"domain-1.test") ||
        !search_match(&t,"ALIAS.TEST","cache",1,2,"domain-1.test") ||
        !search_match(&t,"DB8::A","",1,2,"domain-1.test") ||
        !search_match(&t,"192.0.2.25","",1023,1024,"domain-1.test") ||
        !search_match(&t,"192.168.1.1","",1023,1024,"domain-1.test") ||
        !search_match(&t,"alias.test","hosts",0,0,NULL)) {
        fprintf(stderr,"Journal capacity, eviction or search results are incorrect\n");
        telemetry_clear(&t);
        return 5;
    }
    /* Export owns its bytes across ring eviction and clear. Nested diagnostics
     * and escaped strings must survive both the page and the full download. */
    struct json_object *special=json_tokener_parse(
        "{\"domain\":\"unique.test\",\"diagnostic\":true,\"path\":\"group\","
        "\"attempts\":[{\"ok\":false,\"ms\":1.25}]}");
    if (!special) return 7;
    json_string(special,"error","quoted \"TLS\"");
    telemetry_record(&t,special);
    char *exported=telemetry_journal_export(&t);
    struct json_object *page=telemetry_snapshot(&t,50,0,"*unique*","group");
    struct json_object *page_rows=json_object_object_get(page,"rows");
    bool same=json_object_array_length(page_rows)==1 &&
        json_object_equal(special,json_object_array_get_idx(page_rows,0));
    json_object_put(page);
    if (!exported || !same) return 8;
    long baseline = -1;
    for (unsigned i = 0; i < 5100; i++) {
        struct json_object *snapshot = telemetry_snapshot(&t,50,0,"","");
        const char *wire = json_object_to_json_string_ext(snapshot, JSON_C_TO_STRING_PLAIN);
        if (!wire || strlen(wire) < 1000) return 2;
        struct json_object *parsed = json_tokener_parse(wire);
        if (!parsed) return 3;
        json_object_put(parsed); json_object_put(snapshot);
        if (i == 999) baseline = resident_kib();
    }
    long final = resident_kib();
    struct journal_view *held=telemetry_pin(&t,0,1);
    telemetry_clear(&t);
    char *pinned=held ? telemetry_export_view(held) : NULL;
    telemetry_unpin(held);
    struct json_object *saved=pinned ? json_tokener_parse(pinned) : NULL;
    if (!saved || !json_object_equal(special,json_object_array_get_idx(saved,0))) return 10;
    free(pinned);
    json_object_put(saved);
    struct json_object *download=json_tokener_parse(exported);
    free(exported);
    if (!download || json_object_array_length(download)!=DNS_JOURNAL_CAPACITY ||
        !json_object_equal(special,json_object_array_get_idx(download,0))) return 9;
    json_object_put(special);
    json_object_put(download);
    if (t.used || t.next || t.total != DNS_JOURNAL_CAPACITY+1) return 6;
    long allowance = 1024;
#if defined(__SANITIZE_ADDRESS__) || defined(SDM_CLANG_ASAN)
    /* ASan's allocation metadata/shadow pages are outside the release heap. */
    allowance = 4096;
#endif
    if (baseline < 0 || final < 0 || final - baseline > allowance) {
        fprintf(stderr,"Repeated JSON snapshots grow RSS: %ld -> %ld KiB\n",baseline,final);
        return 1;
    }
    printf("5100 JSON snapshots: RSS %ld -> %ld KiB; stable\n",baseline,final);
    return 0;
}
