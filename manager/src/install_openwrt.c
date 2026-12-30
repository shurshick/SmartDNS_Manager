/* SPDX-License-Identifier: MIT */
#include "install_internal.h"
#include <signal.h>

extern const unsigned char sdm_luci[];
extern const size_t sdm_luci_size,sdm_proxy_size;
extern const unsigned char sdm_proxy[];

/* Optional LuCI controls. Publish the view before the menu and never
 * replace a different file, including a locally edited version. */
static int luci_file(const char *path,const void *body,size_t len,bool remove,const char *previous) {
  struct stat st;
  if (!lstat(path,&st)) {
    if (!S_ISREG(st.st_mode) || st.st_size>16384) return -1;
    size_t n=0;
    char *data=m_read(path,16384,&n);
    bool same=data && n==len && !memcmp(data,body,len);
    /* The original shortcut predates the controls and had no ACL. */
    char hash[65]={0};
    if (data && previous && !same && !remove) m_hash(data,n,hash);
    free(data);
    if (!same) {
      if (!previous || remove) return -1;
      const char *controls=body==sdm_luci
          ? "b320ef852564c981098aa0ac7bcc5ae9680f2895d0713ff1d8ab103ba5ae4b45"
          : "f0ea16c3be47c87ce9ad53d37d4f6ec3a6e3479eebbf11de4d5bf8493bd77d29";
      if ((strcmp(hash,previous) && (body==sdm_proxy || strcmp(hash,controls))) || m_write(path,body,len)) return -1;
      return chmod(path,0644);
    }
    return remove ? unlink(path) : 0;
  }
  if (errno!=ENOENT) return -1;
  if (remove) return 0;
  int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0644);
  if (fd<0) return -1;
  bool failed=write(fd,body,len)!=(ssize_t)len || fchmod(fd,0644);
  if (close(fd) || failed) {
    unlink(path);
    return -1;
  }
  return 1;
}

static int luci_files(const char *menu,const char *view,const char *acl,const char *proxy,bool remove) {
  static const char entry[]="{\"admin/services/smartdns-manager\":{\"title\":\"SmartDNS Manager\","
      "\"order\":90,\"depends\":{\"acl\":[\"luci-app-smartdns-manager\"]},"
      "\"action\":{\"type\":\"view\",\"path\":\"smartdns-manager\"}},"
      "\"admin/services/sdm-panel/*\":{\"depends\":{\"acl\":[\"luci-app-smartdns-manager\"]},"
      "\"action\":{\"type\":\"function\",\"module\":\"luci.controller.sdm\",\"function\":\"panel\"}}}\n";
  static const char permissions[]="{\"luci-app-smartdns-manager\":{\"description\":\"SmartDNS Manager\","
      "\"read\":{\"ubus\":{\"file\":[\"exec\"]},\"file\":{"
      "\"/usr/sbin/smartdns-manager luci status\":[\"exec\"]}},"
      "\"write\":{\"ubus\":{\"file\":[\"exec\"]},\"file\":{"
      "\"/usr/sbin/smartdns-manager luci start\":[\"exec\"],"
      "\"/usr/sbin/smartdns-manager luci stop\":[\"exec\"],"
      "\"/usr/sbin/smartdns-manager luci restart\":[\"exec\"],"
      "\"/usr/sbin/smartdns-manager luci flush\":[\"exec\"]}}}}\n";
  if (remove) {
    int result=luci_file(menu,entry,sizeof(entry)-1,true,NULL);
    result|=luci_file(view,sdm_luci,sdm_luci_size,true,NULL);
    result|=luci_file(proxy,sdm_proxy,sdm_proxy_size,true,NULL);
    result|=luci_file(acl,permissions,sizeof(permissions)-1,true,NULL);
    return result;
  }
  int granted=luci_file(acl,permissions,sizeof(permissions)-1,false,NULL);
  if (granted<0) return -1;
  int controller=luci_file(proxy,sdm_proxy,sdm_proxy_size,false,
      "f76f0e9d379731c2ebf0f725ba4bcffa06f42e7f8eeeaa7e91ab8150b3379a61");
  int created=controller<0 ? -1 : luci_file(view,sdm_luci,sdm_luci_size,false,
      "25793c45b78e26825c4155959c5e783d9f3409b90b3f82527378f7d6bfa5660b");
  if (created>=0 && luci_file(menu,entry,sizeof(entry)-1,false,
      "4875e6a3ed1106354b9643aa6e7ca15fef4531fd89c32629dbb0d34231df4f40")>=0) return 0;
  if (created>0) luci_file(view,sdm_luci,sdm_luci_size,true,NULL);
  if (controller>0) luci_file(proxy,sdm_proxy,sdm_proxy_size,true,NULL);
  if (granted) luci_file(acl,permissions,sizeof(permissions)-1,true,NULL);
  return -1;
}

void wrt_luci(bool remove) {
  if (!remove && (access("/usr/share/luci/menu.d",F_OK) ||
                  access("/www/luci-static/resources/view",F_OK))) return;
  if (!remove && access("/usr/share/ucode/luci/controller",F_OK)) return;
  if (luci_files("/usr/share/luci/menu.d/luci-app-smartdns-manager.json",
                 "/www/luci-static/resources/view/smartdns-manager.js",
                 "/usr/share/rpcd/acl.d/luci-app-smartdns-manager.json",
                 "/usr/share/ucode/luci/controller/sdm.uc",remove))
    fprintf(stderr,"SmartDNS Manager: не удалось %s пункт LuCI. Проверьте права, свободное место и файлы LuCI и rpcd.\n",
            remove ? "удалить" : "добавить");
  else if (!remove && (access("/usr/bin/ucode",X_OK) || access("/usr/lib/ucode/fs.so",R_OK) ||
                       access("/usr/bin/nc",X_OK))) {
    char *args[]={"/etc/init.d/smartdns-manager","luci_deps",NULL};
    if (m_exec(args[0],args,NULL,5))
      fprintf(stderr,"SmartDNS Manager: не удалось проверить компоненты LuCI. Откройте панель на порту 8092.\n");
  }
}

/* libuci reads /tmp/.uci even with a private -t directory. Give our
 * transaction a different package name, so it only sees its own deltas.
 * libuci locks the original file and commits to the symlink's real target. */
static bool wrt_config_link(void) {
  const char target[]="/etc/config/dhcp";
  if (!symlink(target,WRT_ALIAS)) return true;
  char buf[sizeof(target)];
  ssize_t n=readlink(WRT_ALIAS,buf,sizeof(buf));
  return n==(ssize_t)(sizeof(target)-1) && !memcmp(buf,target,(size_t)n);
}

static int wrt_uci(const char *dir, const char *action, const char *arg,
                   struct buffer *out) {
  char *args[] = {"/sbin/uci", "-q", "-c", WRT_OWNER_DIR, "-t", (char *)dir,
                  (char *)action, (char *)arg, NULL};
  return m_exec(args[0], args, out, 10);
}

static int wrt_set(const char *dir, const char *action, const char *key, const char *value) {
  char arg[1024];
  int n = snprintf(arg,sizeof(arg),WRT_PACKAGE ".@dnsmasq[0].%s%s%s",key,value ? "=" : "",value ? value : "");
  return n < 0 || (size_t)n >= sizeof(arg) || wrt_uci(dir,action,arg,NULL);
}

static bool wrt_stock_allowed(const char *path,bool fallback);

/* An absent list is legal. A failed UCI read of an existing list must
 * never be treated as permission to append a duplicate. */
static int wrt_read(const char *dir,const char *action,const char *suffix,struct buffer *out) {
  char key[96];
  snprintf(key,sizeof(key),"%s.@dnsmasq[0]%s",dir ? WRT_PACKAGE : "dhcp",suffix);
  if (dir) return wrt_uci(dir,action,key,out);
  char *args[]={"/sbin/uci","-q",(char *)action,key,NULL};
  return m_exec(args[0],args,out,10);
}
static bool wrt_option(const char *dir,const char *option,struct buffer *out) {
  if (!wrt_read(dir,"get",option,out)) return true;
  struct buffer section={0};
  char prefix[32];
  snprintf(prefix,sizeof(prefix),"%s=",option);
  bool absent=!wrt_read(dir,"show","",&section) && section.data &&
              strstr(section.data,"=dnsmasq") && !strstr(section.data,prefix);
  free(section.data);
  free(out->data);
  *out=(struct buffer){0};
  return absent;
}

/* Snapshot only global upstreams that will actually be removed. Domain
 * routes and our own endpoint never belong to the stock configuration. */
int wrt_capture(struct installation *i) {
  struct buffer list={0},mode={0};
  int rc=-1;
  char temp[]="/tmp/smartdns-uci.XXXXXX";
  const char *dir=NULL;
  if (m_bool(i->owner,"committed")) {
    if (!wrt_config_link() || !mkdtemp(temp))
      return m_error(&i->m,"Конфигурация DHCP недоступна");
    dir=temp;
  }
  if (wrt_option(dir,".server",&list) && wrt_option(dir,".noresolv",&mode)) {
    if (mode.data) mode.data[strcspn(mode.data,"\r\n")]=0;
    J *servers=json_object_new_array();
    char *save=NULL;
    for (char *s=strtok_r(list.data ? list.data : ""," \t\r\n",&save); s; s=strtok_r(NULL," \t\r\n",&save))
      if (*s!='/' && strcmp(s,WRT_LOCAL) && !m_contains(servers,s))
        json_object_array_add(servers,json_object_new_string(s));
    m_add(i->owner,"servers",servers);
    m_text(i->owner,"noresolv",mode.data ? mode.data : "");
    rc=0;
  }
  if (dir) rmdir(dir);
  free(list.data);
  free(mode.data);
  return rc ? m_error(&i->m,"Не удалось прочитать текущие настройки dnsmasq") : 0;
}

static bool wrt_has_local(char *list) {
  char *save=NULL;
  for (char *s=strtok_r(list ? list : "", " \t\r\n",&save); s; s=strtok_r(NULL," \t\r\n",&save))
    if (!strcmp(s,WRT_LOCAL)) return true;
  return false;
}

/* Inspect committed UCI data through the same private alias used for
 * changes. Neither read nor commit unsubmitted LuCI edits. */
int m_registration_state(bool wrt) {
  struct installation *i=calloc(1,sizeof(*i));
  if (!i) return -1;
  i->keenetic=!wrt;
  i->owner=m_json_file(wrt ? SDM_WRT_OWNER : SDM_PRIORITY_OWNER);
  int result=-1;
  if (owner_valid(i) && m_bool(i->owner,"committed")) {
    if (wrt) {
      char dir[]="/tmp/smartdns-uci.XXXXXX";
      if (wrt_config_link() && mkdtemp(dir)) {
        struct buffer list={0};
        if (wrt_option(dir,".server",&list)) result=wrt_has_local(list.data);
        free(list.data);
        rmdir(dir);
      }
    } else if (m_bool(i->owner,"registration_only") && !m_bool(i->owner,"priority") &&
               !m_bool(i->owner,"home_profile") && !m_bool(i->owner,"auto_priority_pending"))
      result=registration_present(i);
    else result=-2;
  }
  json_object_put(i->owner);
  free(i);
  return result;
}

/* Mode changes own the original server list. A shared-mode watchdog
 * owns only the local entry, including while entering/leaving fallback. */
static int wrt_apply(struct installation *i, bool active,bool local_only) {
  bool shared=active && m_bool(i->owner,"wrt_shared") && wrt_stock_allowed(i->m.conf,false);
  bool exclusive=active && !shared;
  char dir[] = "/tmp/smartdns-uci.XXXXXX";
  if (!wrt_config_link() || !mkdtemp(dir))
    return m_error(&i->m,"Конфигурация DHCP занята или недоступна");
  int result = -1;
  struct buffer section={0}, servers={0}, mode={0}, changes={0};
  if (wrt_uci(dir,"get",WRT_PACKAGE ".@dnsmasq[0]",&section) ||
      !section.data || strcspn(section.data,"\r\n")!=7 || strncmp(section.data,"dnsmasq",7)) goto done;
  /* Missing options are valid for a stock dnsmasq section. */
  if (!wrt_option(dir,".server",&servers)) goto done;
  if (!local_only && !wrt_option(dir,".noresolv",&mode)) goto done;
  J *before = m_get(i->owner,"servers");
  if (!before || !json_object_is_type(before,json_type_array)) goto done;
  bool failed=false,change_local;
  if (local_only) {
    change_local=wrt_has_local(servers.data)!=active;
  } else {
    bool user_servers=false;
    J *current=json_object_new_array();
    char *save=NULL;
    for (char *s=strtok_r(servers.data ? servers.data : "", " \t\r\n",&save); s; s=strtok_r(NULL," \t\r\n",&save)) {
      if (*s!='/' && strcmp(s,WRT_LOCAL)) user_servers=true;
      json_object_array_add(current,json_object_new_string(s));
    }
    for (size_t n=0; n<json_object_array_length(before) && !failed; ++n) {
      const char *s=json_object_get_string(json_object_array_get_idx(before,n));
      if (!s || !strcmp(s,WRT_LOCAL)) continue;
      /* A replacement global list belongs to the user. Do not merge a
       * previous set into it when releasing priority or uninstalling. */
      if ((exclusive || !user_servers) && m_contains(current,s)==exclusive)
        failed=wrt_set(dir,exclusive ? "del_list" : "add_list","server",s);
    }
    change_local=m_contains(current,WRT_LOCAL)!=active;
    json_object_put(current);
    if (mode.data) mode.data[strcspn(mode.data,"\r\n")]=0;
    const char *wanted=exclusive ? "1" : m_str(i->owner,"noresolv");
    if (!failed && (exclusive || (mode.data && !strcmp(mode.data,"1"))) &&
        strcmp(mode.data ? mode.data : "",wanted))
      failed=wrt_set(dir,*wanted ? "set" : "delete","noresolv",*wanted ? wanted : NULL);
  }
  if (!failed && change_local)
    failed=wrt_set(dir,active ? "add_list" : "del_list","server",WRT_LOCAL);
  if (failed || ((!local_only || change_local) && wrt_uci(dir,"changes",WRT_PACKAGE,&changes))) goto done;
  if (change_local && !changes.size) goto done;
  if (changes.size) {
    if (m_write(WRT_RELOAD,"1",1) || wrt_uci(dir,"commit",WRT_PACKAGE,NULL)) goto done;
  }
  if (change_local) {
    free(servers.data);
    servers=(struct buffer){0};
    if (!wrt_option(dir,".server",&servers) || wrt_has_local(servers.data)!=active) goto done;
  }
  /* A failed reload is retried even when the committed values already match. */
  if (!access(WRT_RELOAD,F_OK)) {
    if (run_command(i,"/etc/init.d/dnsmasq","reload",NULL,NULL,NULL)) goto done;
    unlink(WRT_RELOAD);
  }
  const char *route=exclusive ? "active" : shared ? "mixed" : "fallback";
  if (local_only && active && change_local)
    syslog(LOG_NOTICE,"SmartDNS: восстановлена запись %s в dnsmasq",WRT_LOCAL);
  size_t size=0;
  char *state=m_read(SDM_WRT_STATE,32,&size);
  if ((!state || strcmp(state,route)) && m_write(SDM_WRT_STATE,route,strlen(route))) unlink(SDM_WRT_STATE);
  free(state);
  result=0;
done:
  free(section.data); free(servers.data); free(mode.data); free(changes.data);
  char delta[128];
  snprintf(delta,sizeof(delta),"%s/" WRT_PACKAGE,dir);
  unlink(delta); rmdir(dir);
  return result ? m_error(&i->m,"Не удалось переключить DNS в dnsmasq") : 0;
}
int wrt_route(struct installation *i,bool active) {
  size_t size=0;
  char *state=m_read(SDM_WRT_STATE,32,&size);
  bool released=!active && state && !strcmp(state,"fallback");
  free(state);
  return wrt_apply(i,active,released || m_bool(i->owner,"wrt_shared"));
}

/* The snapshot writer appends its marker as the last line. Read only the
 * tail, even for large HOSTS, and require the current snapshot on UDP and TCP. */
static bool wrt_engine_alive(uint8_t *wire) {
  FILE *f=fopen("/etc/smartdns-manager/active.hosts","r");
  if (!f) return false;
  char tail[512], name[DNS_MAX_NAME]={0};
  if (fseek(f,-(long)(sizeof(tail)-1),SEEK_END)) rewind(f);
  size_t end=fread(tail,1,sizeof(tail)-1,f);
  fclose(f);
  tail[end]=0;
  while (end && (tail[end-1]=='\n' || tail[end-1]=='\r')) tail[--end]=0;
  const char *line=strrchr(tail,'\n');
  line=line ? line+1 : tail;
  if (strncmp(line,"1.0.0.1 ",8) || strlen(line+8)>=sizeof(name) ||
      !dns_service_marker(line+8)) return false;
  strcpy(name,line+8);
  for (int tcp=0; tcp<=1; ++tcp) {
    size_t n=0;
    if (m_watchdog_dns(name,tcp!=0,wire,&n) || n<16 ||
        (dns_u16(wire+2)&15) || dns_u16(wire+6)!=1 ||
        memcmp(wire+n-4,"\1\0\0\1",4)) return false;
  }
  return true;
}

/* Also used when procd has stopped the engine and IPC is gone. Require
 * an explicit installed profile. Never infer consent from an empty file. */
static bool wrt_stock_allowed(const char *path,bool fallback) {
  FILE *f=fopen(path,"r");
  if (!f) return false;
  bool normal=false, gateway=false, consent=false, valid=true;
  char line[4096], key[64], value[64];
  while (fgets(line,sizeof(line),f)) {
    if (!strchr(line,'\n') && !feof(f)) { valid=false; break; }
    int n=sscanf(line,"%63s %63s",key,value);
    if (n<1 || key[0]=='#') continue;
    if (n!=2) { valid=false; break; }
    if (!strcmp(key,"dns_profile")) {
      normal=!strcmp(value,"normal");
      gateway=!strcmp(value,"gateway");
    } else if (!strcmp(key,"gateway_fallback"))
      consent=!strcmp(value,"true") || !strcmp(value,"1");
  }
  valid=valid && !ferror(f);
  fclose(f);
  return valid && (normal || (fallback && gateway && consent));
}

/* The installer lock serializes this transaction with the watchdog. Keep
 * stock DNS in place during an outage until the watchdog confirms recovery. */
int wrt_set_priority(struct installation *i,bool enabled) {
  if (!owner_valid(i) || !m_bool(i->owner,"committed"))
    return m_error(&i->m,"Не найдена установка OpenWrt");
  if (!enabled && !wrt_stock_allowed(i->m.conf,false))
    return m_error(&i->m,"Совместный режим доступен только для обычного DNS");
  bool old=m_bool(i->owner,"wrt_shared");
  size_t size=0;
  char *state=m_read(SDM_WRT_STATE,32,&size);
  bool fallback=state && !strcmp(state,"fallback");
  bool known=fallback || (state && (!strcmp(state,"active") || !strcmp(state,"mixed")));
  free(state);
  if (!known) {
    uint8_t *wire=malloc(DNS_MAX_PACKET);
    bool alive=wire && wrt_engine_alive(wire);
    free(wire);
    if (!alive) return m_error(&i->m,"Дождитесь запуска DNS-службы и повторите переключение");
  }
  if (old == !enabled) return 0;
  /* Persist the latest stock list before removing it, including when a
   * previous installation used a different resolver. */
  if (enabled && !fallback && (wrt_capture(i) || m_json_save(i->owner_path,i->owner)))
    return m_error(&i->m,"Не удалось сохранить текущий DNS перед переключением");
  m_flag(i->owner,"wrt_shared",!enabled);
  if ((fallback || !wrt_apply(i,true,false)) && !m_json_save(i->owner_path,i->owner)) return 0;
  m_flag(i->owner,"wrt_shared",old);
  if (!fallback && wrt_apply(i,true,false)) return m_error(&i->m,"Не подтверждён откат dnsmasq");
  return m_error(&i->m,"Не удалось сохранить режим dnsmasq");
}

struct wrt_watch { int previous; unsigned consecutive; };

static int wrt_target(struct wrt_watch *watch,bool allowed,bool local,J *report) {
  int target=-1;
  if (!allowed || (report && !m_bool(report,"stock_allowed"))) {
    watch->consecutive=0;
    return 1; /* Revoke bypass immediately, even while on stock DNS. */
  }
  if (!local) target=0;
  else if (report) {
    const char *state=m_str(report,"state");
    if (!strcmp(state,"up")) target=1;
    if (!strcmp(state,"down")) target=0;
  }
  if (target!=watch->previous || target<0) watch->consecutive=0;
  watch->previous=target;
  if (target<0) return -1;
  if (watch->consecutive<3) ++watch->consecutive;
  return watch->consecutive>=(target ? 3U : 2U) ? target : -1;
}

static int wrt_switch(struct installation *i, bool active,bool periodic) {
  /* A manual service stop may race the final watchdog probe. Wait for that
   * transition, but never block on a running installer. */
  int guard=open("/var/lock/smartdns-openwrt-route.lock",O_RDWR|O_CREAT|O_CLOEXEC,0600);
  if (guard<0) return -1;
  if (flock(guard,LOCK_EX)) { close(guard); return -1; }
  int fd=open(WRT_LOCK,O_RDWR|O_CREAT|O_CLOEXEC,0600);
  if (fd<0) { close(guard); return -1; }
  int result=-1;
  if (!flock(fd,LOCK_EX|LOCK_NB)) {
    strcpy(i->owner_path,SDM_WRT_OWNER);
    i->owner=m_json_file(i->owner_path);
    if (owner_valid(i) && m_bool(i->owner,"committed") &&
        (active || wrt_stock_allowed(i->m.conf,true))) {
      bool shared=m_bool(i->owner,"wrt_shared") && wrt_stock_allowed(i->m.conf,false);
      size_t size=0;
      char *state=m_read(SDM_WRT_STATE,32,&size);
      bool stock=state && !strcmp(state,"fallback");
      free(state);
      /* A regular check repairs only the missing endpoint, even in
       * priority mode. Never replay a stale snapshot on a stock route. */
      if (active && !shared && stock) {
        J *old=json_object_get(m_get(i->owner,"servers"));
        char mode[32];
        snprintf(mode,sizeof(mode),"%s",m_str(i->owner,"noresolv"));
        result=wrt_capture(i);
        if (!result && (!json_object_equal(old,m_get(i->owner,"servers")) ||
                        strcmp(mode,m_str(i->owner,"noresolv"))))
          result=m_json_save(i->owner_path,i->owner);
        json_object_put(old);
        if (!result) result=wrt_apply(i,true,false);
      } else result=wrt_apply(i,active,shared || periodic || stock);
      if (result) unlink(SDM_WRT_STATE);
    }
    json_object_put(i->owner);
    i->owner=NULL;
  }
  close(fd);
  close(guard);
  return result;
}

int m_openwrt_guard(bool release) {
  if (access("/etc/openwrt_release",F_OK)) return 1;
  struct installation *i=calloc(1,sizeof(*i));
  if (!i) return 1;
  strcpy(i->m.conf,"/etc/smartdns.conf");
  if (release) {
    int r=wrt_switch(i,!wrt_stock_allowed(i->m.conf,true),false);
    free(i);
    return r!=0;
  }
  uint8_t *wire=malloc(DNS_MAX_PACKET);
  if (!wire) { free(i); return 1; }
  signal(SIGPIPE,SIG_IGN);
  uint64_t tick=dns_now_ms(),next_check=0;
  int applied=-1;
  bool previous_allowed=false;
  struct wrt_watch watch={0};
  for (;;) {
    bool allowed=wrt_stock_allowed(i->m.conf,true);
    bool local=allowed && wrt_engine_alive(wire);
    J *report=local ? m_ipc(&i->m,"GET","/watchdog",NULL) : NULL;
    int target=wrt_target(&watch,allowed,local,report);
    json_object_put(report);
    bool transition=applied!=target || previous_allowed!=allowed || !access(WRT_RELOAD,F_OK);
    if (target>=0 && (transition || (target && tick>=next_check))) {
      i->m.error[0]=0;
      if (wrt_switch(i,target,!transition)) {
        syslog(LOG_WARNING,"SmartDNS: проверка dnsmasq: %s",*i->m.error ? i->m.error : "настройки заняты или недоступны");
      } else {
        next_check=tick+60000;
        if (transition && (applied>=0 || !target))
          syslog(LOG_NOTICE,"SmartDNS: dnsmasq использует %s",target ? "SmartDNS" :
                 local ? "штатный DNS (внешние DNS недоступны)" : "штатный DNS (движок недоступен)");
        previous_allowed=allowed;
        applied=target;
      }
    }
    /* Anchor the minute to scheduled probes, not twelve accumulated
     * request durations. Never issue a burst of catch-up probes. */
    uint64_t now=dns_now_ms();
    tick+=5000;
    if (tick<=now) tick=now+5000;
    struct timespec wake={(time_t)(tick/1000),(long)(tick%1000)*1000000};
    while (clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&wake,NULL)==EINTR) {}
  }
}
