/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include "default_upstreams.h"
#include "priority.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <syslog.h>
#include <unistd.h>
struct installation {
  struct manager m;
  bool keenetic;
  char bin[4096], panel[4096], owner_path[4096], package[4096];
  J *owner;
  int lockfd;
  bool lock_held;
};
static int run_command(struct installation *i, const char *path, const char *a,
                       const char *b, const char *c, struct buffer *out) {
  char *args[] = {(char *)path, (char *)a, (char *)b, (char *)c, NULL};
  return m_exec(path, args, out, 45)
             ? m_error(&i->m, "Команда %s не выполнена: %.250s", path,
                       out && out->data ? out->data : "")
             : 0;
}
/* The firmware CLI must load KeeneticOS libraries even when the installer
   was started by an Entware shell. Leave Entware tools' environment intact. */
static int run_ndm(const char *path, const char *command, struct buffer *out) {
  char *args[] = {(char *)path, strstr(path, "ndmq") ? "-p" : "-c", (char *)command, NULL};
  if (!strncmp(path, "/opt/", 5) || (!getenv("LD_LIBRARY_PATH") && !getenv("LD_PRELOAD")))
    return m_exec(path, args, out, 45);
  extern char **environ;
  size_t count = 0;
  while (environ[count]) count++;
  char **env = calloc(count + 1, sizeof(*env));
  if (!env) return -1;
  size_t used = 0;
  for (size_t i = 0; i < count; i++)
    if (strncmp(environ[i], "LD_LIBRARY_PATH=", 16) && strncmp(environ[i], "LD_PRELOAD=", 11))
      env[used++] = environ[i];
  int result = m_exec_env(path, args, env, out, 45);
  free(env);
  return result;
}
int m_ndm_command(struct manager *m, const char *command,
               struct buffer *out) {
  const char *paths[] = {"/bin/ndmc",      "/usr/sbin/ndmc", "/usr/bin/ndmc",
                         "/opt/sbin/ndmc", "/opt/bin/ndmc",  "/bin/ndmq",
                         "/usr/sbin/ndmq", "/usr/bin/ndmq",  "/opt/bin/ndmq"};
  for (size_t n = 0; n < sizeof(paths) / sizeof(*paths); n++)
    if (!access(paths[n], X_OK)) {
      struct buffer own = {0};
      struct buffer *result = out ? out : &own;
      int r = run_ndm(paths[n], command, result);
      if (r) m_error(m, "Команда %s не выполнена: %.250s", paths[n],
                     result->data ? result->data : "");
      if (!r && result->data &&
          (strstr(result->data, "error[") ||
           strstr(result->data, "command failed") ||
           strstr(result->data, "Core::Configurator: not found")))
        r = m_error(m, "Keenetic отклонил настройку DNS");
      if (r && !strcmp(command, "show running-config"))
        m_error(m, "Не удалось прочитать исходные настройки DNS Keenetic");
      free(own.data);
      return r;
    }
  return m_error(m, "Не найдены ndmc/ndmq");
}
static int ndm(struct installation *i,const char *command,struct buffer *out) {
  return m_ndm_command(&i->m,command,out);
}
static bool safe_interface(const char *s) {
  return *s && strlen(s) <= 80 &&
         strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456"
                   "789_.:/-") == strlen(s);
}
static void capture_server(J *fields, J *providers, J *manuals) {
  const char *service = m_str(fields, "service"), *iface = NULL;
  bool ipv6 = false;
  if (!strncmp(service, "Dhcp::Client-", 13))
    iface = service + 13;
  else if (!strncmp(service, "Ip6::Dhcp::Client-", 18)) {
    iface = service + 18;
    ipv6 = true;
  }
  if (iface && safe_interface(iface)) {
    bool found = false;
    for (size_t n = 0; n < json_object_array_length(providers); n++) {
      J *v = json_object_array_get_idx(providers, n);
      if (!strcmp(m_str(v, "interface"), iface) && m_bool(v, "ipv6") == ipv6)
        found = true;
    }
    if (!found) {
      J *v = json_object_new_object();
      m_text(v, "interface", iface);
      m_flag(v, "ipv6", ipv6);
      json_object_array_add(providers, v);
    }
  }
  uint8_t ip[4];
  const char *address = m_str(fields, "address"), *port = m_str(fields, "port"),
             *global = m_str(fields, "global");
  if (inet_pton(AF_INET, address, ip) == 1 && ip[0] && ip[0] < 224 &&
      !strcmp(service, "Dns::Manager") && !*m_str(fields, "interface") &&
      !*m_str(fields, "domain") && (!*port || !strcmp(port, "53")) &&
      (!*global || !strcmp(global, "0")) && !m_contains(manuals, address))
    json_object_array_add(manuals, json_object_new_string(address));
}
static int capture_dns(struct installation *i) {
  if (i->keenetic) {
    struct buffer output = {0};
    if (ndm(i, "show ip name-server", &output)) {
      free(output.data);
      return -1;
    }
    J *providers = json_object_new_array(), *manuals = json_object_new_array(),
      *fields = json_object_new_object();
    char *save, *line = strtok_r(output.data ? output.data : "", "\n", &save);
    for (; line; line = strtok_r(NULL, "\n", &save)) {
      while (isspace((unsigned char)*line))
        line++;
      char *colon = strchr(line, ':');
      if (!colon)
        continue;
      *colon++ = 0;
      while (isspace((unsigned char)*colon))
        colon++;
      size_t n = strlen(colon);
      while (n && isspace((unsigned char)colon[n - 1]))
        colon[--n] = 0;
      if (!strcmp(line, "server")) {
        capture_server(fields, providers, manuals);
        json_object_put(fields);
        fields = json_object_new_object();
      } else
        m_text(fields, line, colon);
    }
    capture_server(fields, providers, manuals);
    json_object_put(fields);
    free(output.data);
    m_add(i->owner, "providers", providers);
    m_add(i->owner, "manuals", manuals);
    output = (struct buffer){0};
    if (ndm(i, "show running-config", &output)) {
      free(output.data);
      return -1;
    }
    J *snapshot = m_keenetic_dns_snapshot(output.data);
    free(output.data);
    if (!snapshot)
      return m_error(&i->m, "Не удалось сохранить настройки DNS");
    m_add(i->owner, "original_dns", snapshot);
    /* show ip name-server can label an encrypted upstream as Dns::Manager.
       Restore only actual plain DNS directives, never invent an extra UDP DNS.
     */
    J *plain = json_object_new_array(),
      *directives = m_get(snapshot, "ip_name_servers");
    for (size_t n = 0; n < json_object_array_length(directives); n++) {
      const char *command =
          json_object_get_string(json_object_array_get_idx(directives, n));
      char address[128], extra[32];
      uint8_t numeric[4];
      if (sscanf(command, "ip name-server %127s %31s", address, extra) != 1)
        continue;
      char *port = strchr(address, ':');
      if (port) {
        if (strcmp(port, ":53"))
          continue;
        *port = 0;
      }
      if (inet_pton(AF_INET, address, numeric) == 1 &&
          !m_contains(plain, address))
        json_object_array_add(plain, json_object_new_string(address));
    }
    m_add(i->owner, "manuals", plain);
    return 0;
  }
  struct buffer value = {0};
  run_command(i, "/sbin/uci", "-q", "get", "dhcp.@dnsmasq[0].noresolv", &value);
  if (value.data)
    value.data[strcspn(value.data, "\r\n")] = 0;
  m_text(i->owner, "noresolv", value.data ? value.data : "");
  free(value.data);
  value = (struct buffer){0};
  run_command(i, "/sbin/uci", "-q", "get", "dhcp.@dnsmasq[0].server", &value);
  J *servers = json_object_new_array();
  if (value.data) {
    char *save, *s = strtok_r(value.data, " \t\r\n", &save);
    for (; s; s = strtok_r(NULL, " \t\r\n", &save))
      if (*s != '/')
        json_object_array_add(servers, json_object_new_string(s));
  }
  free(value.data);
  m_add(i->owner, "servers", servers);
  i->m.error[0] = 0;
  return 0;
}
static int providers(struct installation *i, bool enable) {
  J *rows = m_get(i->owner, "providers");
  if (!rows)
    return 0;
  for (size_t n = 0; n < json_object_array_length(rows); n++) {
    J *row = json_object_array_get_idx(rows, n);
    const char *iface = m_str(row, "interface");
    if (!safe_interface(iface))
      return m_error(&i->m, "Неверный интерфейс DNS в журнале");
    char command[256];
    snprintf(command, sizeof(command), "%sinterface %s %s", enable ? "" : "no ",
             iface,
             m_bool(row, "ipv6") ? "ipv6 name-servers auto"
                                 : "ip dhcp client name-servers");
    if (ndm(i, command, NULL))
      return -1;
  }
  if (enable)
    for (size_t n = 0; n < json_object_array_length(rows); n++) {
      J *row = json_object_array_get_idx(rows, n);
      if (m_bool(row, "ipv6"))
        continue;
      char command[256];
      snprintf(command, sizeof(command), "interface %s ip dhcp client renew",
               m_str(row, "interface"));
      if (ndm(i, command, NULL))
        return -1;
    }
  return 0;
}
static int registration_present(struct installation *i) {
  struct buffer output = {0};
  if (ndm(i, "show ip name-server", &output)) {
    free(output.data);
    return -1;
  }
  char expected[64];
  snprintf(expected, sizeof(expected), "%.63s", m_str(i->owner, "target"));
  char *colon = strrchr(expected, ':');
  if (!colon) {
    free(output.data);
    return -1;
  }
  *colon = 0;
  char address[128] = "", port[32] = "", *save,
       *line = strtok_r(output.data ? output.data : "", "\n", &save);
  bool found = false;
  for (; line; line = strtok_r(NULL, "\n", &save)) {
    while (isspace((unsigned char)*line))
      line++;
    if (!strncmp(line, "server:", 7) || !strncmp(line, "address:", 8)) {
      if (!strcmp(address, expected) && !strcmp(port, "5354"))
        found = true;
      address[0] = port[0] = 0;
    }
    if (!strncmp(line, "address:", 8))
      sscanf(line + 8, "%127s", address);
    else if (!strncmp(line, "port:", 5))
      sscanf(line + 5, "%31s", port);
  }
  if (!strcmp(address, expected) && !strcmp(port, "5354"))
    found = true;
  free(output.data);
  return found ? 1 : 0;
}
#define WRT_LOCAL "127.0.0.1#5354"
#define WRT_RELOAD "/var/run/smartdns-dnsmasq-reload"
#define WRT_LOCK "/var/lock/smartdns-manager-install.lock"

#define WRT_OWNER_DIR "/etc/smartdns-manager-install"
#define WRT_PACKAGE "smartdns_dhcp"
#define WRT_ALIAS WRT_OWNER_DIR "/" WRT_PACKAGE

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

static int wrt_route(struct installation *i, bool active) {
  char dir[] = "/tmp/smartdns-uci.XXXXXX";
  if (!wrt_config_link() || !mkdtemp(dir))
    return m_error(&i->m,"Конфигурация DHCP занята или недоступна");
  int result = -1;
  struct buffer section={0}, servers={0}, mode={0}, changes={0};
  if (wrt_uci(dir,"get",WRT_PACKAGE ".@dnsmasq[0]",&section) ||
      !section.data || strcspn(section.data,"\r\n")!=7 || strncmp(section.data,"dnsmasq",7)) goto done;
  /* Missing options are valid for a stock dnsmasq section. */
  wrt_uci(dir,"get",WRT_PACKAGE ".@dnsmasq[0].server",&servers);
  wrt_uci(dir,"get",WRT_PACKAGE ".@dnsmasq[0].noresolv",&mode);
  J *before = m_get(i->owner,"servers");
  if (!before || !json_object_is_type(before,json_type_array)) goto done;
  J *current=json_object_new_array();
  char *save=NULL;
  for (char *s=strtok_r(servers.data ? servers.data : "", " \t\r\n",&save); s; s=strtok_r(NULL," \t\r\n",&save))
    json_object_array_add(current,json_object_new_string(s));
  bool failed=false;
  for (size_t n=0; n<json_object_array_length(before) && !failed; ++n) {
    const char *s=json_object_get_string(json_object_array_get_idx(before,n));
    if (!s || !strcmp(s,WRT_LOCAL)) continue;
    if (m_contains(current,s)==active)
      failed=wrt_set(dir,active ? "del_list" : "add_list","server",s);
  }
  if (!failed && m_contains(current,WRT_LOCAL)!=active)
    failed=wrt_set(dir,active ? "add_list" : "del_list","server",WRT_LOCAL);
  json_object_put(current);
  if (mode.data) mode.data[strcspn(mode.data,"\r\n")]=0;
  const char *wanted=active ? "1" : m_str(i->owner,"noresolv");
  if (!failed && strcmp(mode.data ? mode.data : "",wanted))
    failed=wrt_set(dir,*wanted ? "set" : "delete","noresolv",*wanted ? wanted : NULL);
  if (failed || wrt_uci(dir,"changes",WRT_PACKAGE,&changes)) goto done;
  if (changes.size) {
    if (m_write(WRT_RELOAD,"1",1) || wrt_uci(dir,"commit",WRT_PACKAGE,NULL)) goto done;
  }
  /* A failed reload is retried even when the committed values already match. */
  if (!access(WRT_RELOAD,F_OK)) {
    if (run_command(i,"/etc/init.d/dnsmasq","reload",NULL,NULL,NULL)) goto done;
    unlink(WRT_RELOAD);
  }
  result=0;
done:
  free(section.data); free(servers.data); free(mode.data); free(changes.data);
  char delta[128];
  snprintf(delta,sizeof(delta),"%s/" WRT_PACKAGE,dir);
  unlink(delta); rmdir(dir);
  return result ? m_error(&i->m,"Не удалось переключить DNS в dnsmasq") : 0;
}
static int encrypted_dns(struct installation *i, bool restore) {
  J *snapshot = m_get(i->owner, "original_dns");
  if (!snapshot)
    return 0; /* Older owned installations never changed DoH/DoT. */
  const char *names[] = {"https", "tls"};
  for (unsigned k = 0; k < 2; k++) {
    J *commands = m_get(snapshot, names[k]);
    if (restore) {
      for (size_t n = 0; n < json_object_array_length(commands); n++) {
        const char *command =
            json_object_get_string(json_object_array_get_idx(commands, n));
        char prefix[64];
        snprintf(prefix, sizeof(prefix), "dns-proxy %s upstream ", names[k]);
        if (strncmp(command, prefix, strlen(prefix)) ||
            strpbrk(command, "\r\n") || ndm(i, command, NULL))
          return -1;
      }
    } else if (json_object_array_length(commands)) {
      char command[64];
      snprintf(command, sizeof(command), "no dns-proxy %s upstream", names[k]);
      if (ndm(i, command, NULL))
        return -1;
    }
  }
  return 0;
}
/* Home-profile trial: only change the default for clients of Home. */
#define HOME_PROFILE "SmartDNSManager"
struct home_state {
  char engine[81], kind[81], assignment[81];
  bool exists, upstream, foreign, referenced, modified, intercept;
};
static bool host_mac(char *mac) {
  if (strlen(mac) != 17) return false;
  for (size_t n = 0; n < 17; n++) {
    unsigned char c = (unsigned char)mac[n];
    if (n % 3 == 2 ? c != ':' : !isxdigit(c)) return false;
    mac[n] = (char)tolower(c);
  }
  return !(strtol(mac, NULL, 16) & 1) && strcmp(mac, "00:00:00:00:00:00");
}
static int read_home(struct installation *i, struct home_state *s, J *bindings) {
  struct buffer conf = {0};
  memset(s, 0, sizeof(*s));
  if (ndm(i, "show running-config", &conf) || !conf.data) {
    free(conf.data);
    return -1;
  }
  bool inside = false;
  char *save = NULL;
  for (char *line = strtok_r(conf.data, "\r\n", &save); line;
       line = strtok_r(NULL, "\r\n", &save)) {
    if (!isspace((unsigned char)*line)) {
      inside = !strcmp(line, "dns-proxy");
      continue;
    }
    if (!inside) continue;
    while (isspace((unsigned char)*line)) line++;
    if (strncmp(line, "filter ", 7)) continue;
    char id[81], target[128], kind[81], iface[81], extra;
    if (sscanf(line, "filter engine %80s", s->engine) == 1) continue;
    if (sscanf(line, "filter assign interface %80s %80s %80s", kind, iface, id) == 3 &&
        (!strcmp(iface, "Bridge0") || !strcmp(iface,"Home"))) {
      if (strcmp(kind,"profile") && strcmp(kind,"preset")) goto invalid;
      if (*s->assignment || !safe_interface(id)) goto invalid;
      strcpy(s->kind,kind);
      strcpy(s->assignment,id);
      continue;
    }
    if (!strncmp(line, "filter assign host ", 19)) {
      char mac[81];
      if (sscanf(line + 19, "%80s %80s %80s %c", kind, mac, id, &extra) != 3 ||
          !host_mac(mac)) {
        /* Unknown syntax: never infer that this device has no policy. */
        if (bindings) goto invalid;
      } else {
        bool ours = !strcmp(kind,"profile") && !strcmp(id,HOME_PROFILE);
        if (bindings) m_flag(bindings, mac, ours);
        if (ours && m_bool(m_get(i->owner,"home_clients"),mac)) continue;
      }
    }
    if (sscanf(line, "filter profile %80s", id) == 1 && !strcmp(id, HOME_PROFILE)) {
      s->exists = true;
      if (sscanf(line, "filter profile " HOME_PROFILE " dns53 upstream %127s %c", target, &extra) == 1 &&
          !strcmp(target,m_str(i->owner,"target"))) s->upstream = true;
      else if (!strcmp(line,"filter profile " HOME_PROFILE " intercept enable")) s->intercept = true;
      else if (strcmp(line,"filter profile " HOME_PROFILE) &&
               strcmp(line,"filter profile " HOME_PROFILE " intercept disable") &&
               strcmp(line,"filter profile " HOME_PROFILE " intercept no enable")) s->modified = true;
      continue;
    }
    s->foreign = true;
    if (strstr(line, " " HOME_PROFILE)) s->referenced = true;
  }
  free(conf.data);
  return 0;
invalid:
  free(conf.data);
  return m_error(&i->m,"Не удалось распознать прежний профиль домашней сети");
}
static int home_state(struct installation *i, struct home_state *s) {
  return read_home(i, s, NULL);
}
/* Take one snapshot. Do not turn a client visit into a permanent DNS policy
 * unless the administrator explicitly requests device assignments. */
static void active_home_hosts(char *text, J *hosts) {
  char mac[81] = "", *save = NULL;
  bool active = false, registered = false, home = false, iface = false, block = false;
  for (char *line = strtok_r(text, "\r\n", &save); ; line = strtok_r(NULL, "\r\n", &save)) {
    if (line) {
      while (isspace((unsigned char)*line)) line++;
      size_t len = strlen(line);
      while (len && isspace((unsigned char)line[len-1])) line[--len] = 0;
    }
    if (!line || !strcmp(line, "host:")) {
      if (block && active && registered && home && host_mac(mac)) m_flag(hosts, mac, true);
      if (!line) break;
      block = true;
      active = registered = home = iface = false;
      *mac = 0;
    } else if (block) {
      char key[64], value[81], extra;
      if (!strcmp(line, "interface:")) { iface = true; continue; }
      if (sscanf(line, "%63[^:]: %80s %c", key, value, &extra) != 2) { iface = false; continue; }
      if (iface && !strcmp(key,"id")) home = !strcmp(value,"Bridge0");
      if (!strcmp(key,"mac")) snprintf(mac,sizeof(mac),"%s",value);
      if (!strcmp(key,"registered")) registered = !strcmp(value,"yes");
      if (!strcmp(key,"active")) active = !strcmp(value,"yes");
    }
  }
}
static int home_clients(struct installation *i, bool remove) {
  J *owned = m_get(i->owner,"home_clients");
  if (remove && !owned) return 0;
  struct home_state s;
  struct buffer inventory = {0};
  J *bindings = json_object_new_object(), *hosts = json_object_new_object();
  int result = -1;
  if (!bindings || !hosts || read_home(i, &s, bindings)) goto done;
  if (remove) {
    if (s.referenced) { m_error(&i->m,"Есть независимые назначения профиля SmartDNS"); goto done; }
  } else {
    if (strcmp(s.engine,"public") || strcmp(s.assignment,HOME_PROFILE) || !s.upstream || s.modified || s.intercept) {
      m_error(&i->m,"Профиль SmartDNS домашней сети не подтверждён"); goto done;
    }
    if (ndm(i,"show ip hotspot",&inventory) || !inventory.data) goto done;
    active_home_hosts(inventory.data, hosts);
    if (!owned) { owned = json_object_new_object(); if (!owned) goto done; m_add(i->owner,"home_clients",owned); }
  }
  if (!json_object_is_type(owned,json_type_object)) goto done;
  J *list = remove ? owned : hosts;
  unsigned changed = 0;
  json_object_object_foreach(list, mac, value) {
    (void)value;
    if (remove ? !m_bool(bindings,mac) : m_get(bindings,mac) != NULL) continue;
    if (!remove) {
      m_flag(owned,mac,true);
      m_flag(i->owner,"home_clients_save_pending",true);
      if (m_json_save(i->owner_path,i->owner)) goto done;
    }
    char cmd[192];
    snprintf(cmd,sizeof(cmd),remove ? "no dns-proxy filter assign host profile %s" :
             "dns-proxy filter assign host profile %s " HOME_PROFILE, mac);
    if (ndm(i,cmd,NULL)) goto done;
    changed++;
  }
  if (!remove && m_bool(i->owner,"home_clients_save_pending")) {
    if (ndm(i,"system configuration save",NULL)) goto done;
    json_object_object_del(i->owner,"home_clients_save_pending");
    if (m_json_save(i->owner_path,i->owner)) goto done;
  }
  if (!remove) printf("Закреплён профиль для новых устройств Home: %u.\n", changed);
  result = 0;
done:
  free(inventory.data); json_object_put(bindings); json_object_put(hosts);
  return result;
}
static int home_prepare(struct installation *i, const char *lan) {
  struct buffer info = {0};
  char *save = NULL;
  bool home = false, addr = false, priv = false;
  if (!ndm(i,"show interface Home",&info) && info.data)
    for (char *line=strtok_r(info.data,"\r\n",&save); line; line=strtok_r(NULL,"\r\n",&save)) {
      char key[64], val[128];
      if (sscanf(line," %63[^:]: %127s",key,val)!=2) continue;
      if (!strcmp(key,"id") && !strcmp(val,"Bridge0")) home=true;
      if (!strcmp(key,"address") && !strcmp(val,lan)) addr=true;
      if (!strcmp(key,"security-level") && !strcmp(val,"private")) priv=true;
    }
  free(info.data);
  if (!home || !addr || !priv) return m_error(&i->m,"LAN-адрес не подтверждён для домашнего сегмента Bridge0");
  struct home_state s;
  if (home_state(i,&s)) return -1;
  if (s.exists || s.referenced || (*s.engine && strcmp(s.engine,"public")) ||
      (!*s.engine && (s.foreign || *s.assignment)))
    return m_error(&i->m,"Конфликт с существующей настройкой DNS-профилей Keenetic");
  m_flag(i->owner,"home_profile",true);
  m_flag(i->owner,"home_engine_added",!*s.engine);
  m_text(i->owner,"home_previous_kind",s.kind);
  m_text(i->owner,"home_previous",s.assignment);
  printf("Домашний сегмент Bridge0. Прежний профиль: %s.\n",*s.assignment?s.assignment:"системный");
  return 0;
}
static int home_route(struct installation *i, bool install) {
  struct home_state s;
  if (home_state(i,&s)) return -1;
  char cmd[384];
  if (install) {
    snprintf(cmd,sizeof(cmd),"dns-proxy filter profile " HOME_PROFILE " dns53 upstream %s",m_str(i->owner,"target"));
    if (ndm(i,cmd,NULL) || ndm(i,"no dns-proxy filter profile " HOME_PROFILE " intercept enable",NULL) ||
        (!*s.engine && ndm(i,"dns-proxy filter engine public",NULL)) ||
        ndm(i,"dns-proxy filter assign interface profile Bridge0 " HOME_PROFILE,NULL)) return -1;
    if (home_state(i,&s) || strcmp(s.engine,"public") || !s.upstream || s.intercept ||
        strcmp(s.assignment,HOME_PROFILE))
      return m_error(&i->m,"Keenetic не подтвердил назначение домашнего профиля");
  } else {
    const char *previous=m_str(i->owner,"home_previous"), *kind=m_str(i->owner,"home_previous_kind");
    if (s.referenced) return m_error(&i->m,"Профиль SmartDNS назначен дополнительным устройствам или сегментам");
    if (home_clients(i,true)) return -1;
    if (!strcmp(s.assignment,HOME_PROFILE)) {
      if (*previous) {
        if (!safe_interface(previous) || (strcmp(kind,"profile") && strcmp(kind,"preset"))) return -1;
        snprintf(cmd,sizeof(cmd),"dns-proxy filter assign interface %s Bridge0 %s",kind,previous);
      } else snprintf(cmd,sizeof(cmd),"no dns-proxy filter assign interface profile Bridge0");
      if (ndm(i,cmd,NULL)) return -1;
    }
    if (s.exists && !s.modified && ndm(i,"no dns-proxy filter profile " HOME_PROFILE,NULL)) return -1;
    if (m_bool(i->owner,"home_engine_added") && !strcmp(s.engine,"public") &&
        !s.foreign && !s.modified && (!*s.assignment || !strcmp(s.assignment,HOME_PROFILE)) &&
        ndm(i,"no dns-proxy filter engine",NULL)) return -1;
  }
  return ndm(i,"system configuration save",NULL);
}
static bool priority_link(void) {
  char dst[160];
  ssize_t n=readlink(SDM_PRIORITY_INIT,dst,sizeof(dst)-1);
  if (n<0) return false;
  dst[n]=0;
  return !strcmp(dst,"S56smartdns-dns");
}
static int priority_start(struct installation *i) {
  if (!priority_link() && symlink("S56smartdns-dns",SDM_PRIORITY_INIT))
    return m_error(&i->m,"Не удалось создать службу приоритета");
  return run_command(i,SDM_PRIORITY_INIT,"start",NULL,NULL,NULL);
}
static int priority_stop(struct installation *i) {
  if (priority_link() && run_command(i,SDM_PRIORITY_INIT,"stop",NULL,NULL,NULL)) return -1;
  return run_command(i,i->bin,"priority-release",NULL,NULL,NULL);
}
static int priority_remove(struct installation *i) {
  if (priority_stop(i)) return -1;
  if (priority_link() && unlink(SDM_PRIORITY_INIT)) return -1;
  /* Discard an owned runtime entry if a separate router settings save persisted it. */
  return ndm(i,"system configuration save",NULL);
}
static int register_plain(struct installation *i, bool install) {
  char command[512];
  snprintf(command, sizeof(command), "%sip name-server %s",
           install ? "" : "no ", m_str(i->owner, "target"));
  int command_result = ndm(i, command, NULL);
  if (install && command_result)
    return -1;
  if (registration_present(i) != (install ? 1 : 0))
    return m_error(&i->m, "Не подтверждена регистрация DNS в KeeneticOS");
  return ndm(i, "system configuration save", NULL);
}
static int route_dns(struct installation *i, bool install) {
  if (i->keenetic && m_bool(i->owner,"priority")) return install ? priority_start(i) : priority_remove(i);
  if (i->keenetic && m_bool(i->owner,"home_profile")) return home_route(i,install);
  if (i->keenetic) {
    char command[512];
    if (m_bool(i->owner, "registration_only")) {
      return register_plain(i,install);
    }
    if (install) {
      snprintf(command, sizeof(command), "ip name-server %s",
               m_str(i->owner, "target"));
      if (ndm(i, command, NULL) || providers(i, false) ||
          encrypted_dns(i, false))
        return -1;
      J *manuals = m_get(i->owner, "manuals");
      for (size_t n = 0; n < json_object_array_length(manuals); n++) {
        const char *ip =
            json_object_get_string(json_object_array_get_idx(manuals, n));
        uint8_t numeric[4];
        if (inet_pton(AF_INET, ip, numeric) != 1)
          return -1;
        snprintf(command, sizeof(command), "no ip name-server %s", ip);
        if (ndm(i, command, NULL))
          return -1;
      }
    } else {
      J *manuals = m_get(i->owner, "manuals");
      for (size_t n = 0; n < json_object_array_length(manuals); n++) {
        const char *ip =
            json_object_get_string(json_object_array_get_idx(manuals, n));
        uint8_t numeric[4];
        if (inet_pton(AF_INET, ip, numeric) != 1)
          return -1;
        snprintf(command, sizeof(command), "ip name-server %s", ip);
        if (ndm(i, command, NULL))
          return -1;
      }
      if (providers(i, true) || encrypted_dns(i, true))
        return -1;
      snprintf(command, sizeof(command), "no ip name-server %s",
               m_str(i->owner, "target"));
      if (ndm(i, command, NULL) && registration_present(i) != 0)
        return -1;
    }
    return ndm(i, "system configuration save", NULL);
  }
  return wrt_route(i,install);
}
static int remove_tree(const char *path) {
  struct stat st;
  if (lstat(path, &st))
    return errno == ENOENT ? 0 : -1;
  if (!S_ISDIR(st.st_mode))
    return unlink(path);
  DIR *d = opendir(path);
  if (!d)
    return -1;
  struct dirent *entry;
  int result = 0;

  while ((entry = readdir(d))) {
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
      continue;
    char sub[4352];
    if (snprintf(sub, sizeof(sub), "%s/%s", path, entry->d_name) >=
            (int)sizeof(sub) ||
        remove_tree(sub))
      result = -1;
  }
  closedir(d);
  return result ? -1 : rmdir(path);
}
static int copy_file(struct installation *i, const char *rel,
                     const char *destination) {
  char source[4352];
  snprintf(source, sizeof(source), "%s/%s", i->package, rel);
  size_t n;
  char *data = m_read(source, 24 << 20, &n);
  if (!data)
    return m_error(&i->m, "Нет файла пакета: %s", rel);
  int r = m_write(destination, data, n);
  free(data);
  if (!r)
    r = chmod(destination, 0755);
  return r ? m_error(&i->m, "Не удалось установить %s", destination) : 0;
}
static unsigned probe_domain(const char *address, const char *domain) {
  uint8_t *wire = malloc(DNS_MAX_PACKET);
  if (!wire)
    return 0;
  unsigned result = 0;
  for (unsigned tcp = 0; tcp < 2; tcp++) {
    size_t n = 0;
    if (!m_dns(address, domain, 1, tcp != 0, wire, &n) &&
        m_recovery_answer(wire, n))
      result |= 1U << tcp;
  }
  free(wire);
  return result;
}
static unsigned recovery_probe(const char *address) {
  return probe_domain(address, "example.com");
}
static int plain_probe(const char *address) {
  return recovery_probe(address) ? 0 : -1;
}
static bool resolver_answers(const char *endpoint) {
  /* A valid positive answer proves the resolver can serve an ordinary query.
     Try other real domains if the first is filtered or unavailable. */
  const char *const domains[] = {"example.com", "www.iana.org", "github.com"};
  for (size_t n = 0; n < sizeof(domains) / sizeof(domains[0]); n++) {
    unsigned transports = probe_domain(endpoint, domains[n]);
    fprintf(stderr, "DNS recovery %s %s: UDP=%s TCP=%s\n", endpoint, domains[n],
            transports & 1 ? "OK" : "FAIL", transports & 2 ? "OK" : "FAIL");
    if (transports)
      return true;
  }
  return false;
}
static void bootstrap_config(struct installation *i, struct buffer *conf) {
  const char *tested[] = {"1.1.1.1:53", "77.88.8.8:53", "8.8.8.8:53"};
  const char *defaults[] = {"77.88.8.8:53",
                            "77.88.8.8:1253",
                            "8.8.8.8:53",
                            "1.1.1.1:53",
                            "[2606:4700:4700::1111]:53",
                            "[2001:4860:4860::8888]:53"};
  J *seen = json_object_new_array(),
    *checks = m_get(i->owner, "recovery_transports");
  for (unsigned phase = 0; phase < 2; phase++) {
    size_t count = phase ? 6 : 3;
    for (size_t n = 0; n < count; n++) {
      const char *address = phase ? defaults[n] : tested[n];
      if ((!phase && !m_bool(m_get(checks, address), "tcp")) ||
          m_contains(seen, address))
        continue;
      m_printf(conf, "bootstrap %s\n", address);
      json_object_array_add(seen, json_object_new_string(address));
    }
  }
  json_object_put(seen);
}
static int verify_original_dns(struct installation *i) {
  struct ifaddrs *addresses = NULL;
  getifaddrs(&addresses);
  J *endpoints = m_recovery_endpoints(m_str(i->owner, "target"), addresses);
  if (addresses)
    freeifaddrs(addresses);
  const char *saved = m_str(i->owner, "recovery_endpoint");
  if (*saved) {
    json_object_put(endpoints);
    endpoints = json_object_new_array();
    json_object_array_add(endpoints, json_object_new_string(saved));
  }
  for (size_t n = 0; n < json_object_array_length(endpoints); n++) {
    const char *endpoint =
        json_object_get_string(json_object_array_get_idx(endpoints, n));
    if (resolver_answers(endpoint)) {
      m_text(i->owner, "recovery_endpoint", endpoint);
      json_object_put(endpoints);
      return 0;
    }
  }
  json_object_put(endpoints);
  return m_error(&i->m, "Не подтверждена работа исходного системного DNS");
}
static int restore_original_dns(struct installation *i, bool verify) {
  if (i->keenetic && m_bool(i->owner,"priority")) return priority_remove(i);
  if (i->keenetic && m_bool(i->owner,"home_profile"))
    return home_route(i,false);
  if (route_dns(i, false) || (i->keenetic && registration_present(i) != 0) ||
      run_command(i, i->m.init, "stop", NULL, NULL, NULL))
    goto protect;
  if (!verify)
    return 0;
  for (unsigned n = 0; n < 4; n++) {
    if (!verify_original_dns(i))
      return 0;
    struct timespec pause = {0, 250000000};
    nanosleep(&pause, NULL);
  }
protect:
  run_command(i, i->m.init, "start", NULL, NULL, NULL);
  route_dns(i, true);
  return m_error(&i->m, verify ?
      "Восстановление исходного DNS не подтверждено; SmartDNS и файлы сохранены" :
      "Не удалось восстановить настройки штатного DNS; SmartDNS и файлы сохранены");
}
static int free_port(unsigned port) {
  for (unsigned type = 0; type < 2; type++) {
    int fd = socket(AF_INET, type ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0)
      return -1;
    if (type) {
      int yes = 1;
      setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    }
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    int r = bind(fd, (struct sockaddr *)&a, sizeof(a));
    if (!r && type)
      r = listen(fd, 1);
    close(fd);
    if (r)
      return -1;
  }
  return 0;
}
static int validate_files(struct installation *i, bool installed) {
  char path[4352];
  snprintf(path, sizeof(path), "%s/manifest.json", i->package);
  J *files = installed ? m_copy(m_get(i->owner, "files")) : m_json_file(path);
  if (!files || !json_object_is_type(files, json_type_object)) {
    if (files)
      json_object_put(files);
    return m_error(&i->m, "Нет списка контрольных сумм");
  }
  int result = 0;
  if (!installed && (!m_get(files, "bin/smartdns-manager") ||
                     !m_get(files, "services/smartdns-dns") ||
                     !m_get(files, "services/smartdns-manager") ||
                     !m_get(files, "seed/russiafancy.hosts") ||
                     !m_get(files, "platform.txt"))) {
    json_object_put(files);
    return m_error(&i->m, "Неполный установочный пакет");
  }
  if (installed && (!m_get(files, i->bin) || !m_get(files, i->m.init) ||
                    !m_get(files, i->panel))) {
    json_object_put(files);
    return m_error(&i->m, "Неполный журнал владения файлами");
  }
  json_object_object_foreach(files, key, value) {
    if (*key == '/' && !installed) {
      result = -1;
      break;
    }
    if (strstr(key, "..")) {
      result = -1;
      break;
    }
    if (installed)
      snprintf(path, sizeof(path), "%s", key);
    else
      snprintf(path, sizeof(path), "%s/%s", i->package, key);
    struct stat st;
    if (lstat(path, &st) || !S_ISREG(st.st_mode)) {
      result = -1;
      break;
    }
    size_t n;
    char *data = m_read(path, 32 << 20, &n);
    char hash[65];
    if (data)
      m_hash(data, n, hash);
    free(data);
    if (!data || strcmp(hash, json_object_get_string(value))) {
      result = -1;
      break;
    }
  }
  json_object_put(files);
  return result ? m_error(&i->m,
                          "Файлы изменены или контрольные суммы не совпадают")
                : 0;
}
static int cleanup(struct installation *i) {
  const char *files[] = {i->m.init, i->panel, i->bin, i->m.conf};
  for (size_t n = 0; n < 4; n++)
    if (unlink(files[n]) && errno != ENOENT)
      return -1;
  if (remove_tree(i->m.dir))
    return -1;
  if (i->keenetic) {
    unlink("/opt/var/log/smartdns-dns.log");
    unlink("/opt/var/log/smartdns-dns.log.previous");
    unlink("/opt/var/log/smartdns-manager.log");
    unlink("/opt/var/run/smartdns-dns.pid");
    unlink("/opt/var/run/smartdns-manager.pid");
  }
  char state[4096];
  snprintf(state, sizeof(state), "%s", i->owner_path);
  char *slash = strrchr(state, '/');
  if (slash)
    *slash = 0;
  return remove_tree(state);
}
static int stop_services(struct installation *i) {
  int r = run_command(i, i->panel, "stop", NULL, NULL, NULL);
  int s = run_command(i, i->m.init, "stop", NULL, NULL, NULL);
  if (!i->keenetic) {
    run_command(i, i->panel, "disable", NULL, NULL, NULL);
    run_command(i, i->m.init, "disable", NULL, NULL, NULL);
  }
  return r || s ? -1 : 0;
}
static bool owner_valid(struct installation *i) {
  if (!i->owner || strcmp(m_str(i->owner, "product"), "SmartDNS Manager") ||
      strcmp(m_str(i->owner, "layout"), "c11-clean-v1") ||
      strcmp(m_str(i->owner, "platform"), i->keenetic ? "keenetic" : "openwrt"))
    return false;
  char target[128];
  snprintf(target, sizeof(target), "%s", m_str(i->owner, "target"));
  char *port = strrchr(target, ':');
  if (!port || strcmp(port, ":5354"))
    return false;
  *port = 0;
  uint8_t ip[4];
  return inet_pton(AF_INET, target, ip) == 1 &&
         (i->keenetic ? (ip[0] && ip[0] != 127 && ip[0] < 224)
                      : !strcmp(target, "127.0.0.1"));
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
    if (m_dns("127.0.0.1:5354",name,1,tcp!=0,wire,&n) || n<16 ||
        (dns_u16(wire+2)&15) || dns_u16(wire+6)!=1 ||
        memcmp(wire+n-4,"\1\0\0\1",4)) return false;
  }
  return true;
}

static int wrt_switch(struct installation *i, bool active) {
  /* A manual service stop may race the final watchdog probe. Wait for that
   * transition, but never block on a running installer. */
  int guard=open("/var/lock/smartdns-openwrt-route.lock",O_RDWR|O_CREAT|O_CLOEXEC,0600);
  if (guard<0) return -1;
  if (flock(guard,LOCK_EX)) { close(guard); return -1; }
  int fd=open(WRT_LOCK,O_RDWR|O_CREAT|O_CLOEXEC,0600);
  if (fd<0) { close(guard); return -1; }
  int result=-1;
  if (!flock(fd,LOCK_EX|LOCK_NB)) {
    i->owner=m_json_file("/etc/smartdns-manager-install/owner.json");
    if (owner_valid(i) && m_bool(i->owner,"committed"))
      result=wrt_route(i,active);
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
  if (release) {
    int r=wrt_switch(i,false);
    free(i);
    return r!=0;
  }
  uint8_t *wire=malloc(DNS_MAX_PACKET);
  if (!wire) { free(i); return 1; }
  int applied=-1, previous=-1;
  unsigned consecutive=0;
  for (;;) {
    int healthy=wrt_engine_alive(wire);
    if (healthy!=previous) consecutive=0;
    previous=healthy;
    if (consecutive<3) ++consecutive;
    if ((applied!=healthy || !access(WRT_RELOAD,F_OK)) && consecutive>=(healthy ? 3U : 2U) &&
        !wrt_switch(i,healthy)) {
      if (applied>=0 || !healthy)
        syslog(LOG_NOTICE,"SmartDNS: dnsmasq использует %s",healthy ? "SmartDNS" : "штатный DNS");
      applied=healthy;
    }
    sleep(5);
  }
}
/* Keep the original owner record and executables until the new services pass verification. */
static void upgrade_path(const struct installation *i, const char *name,
                         char path[4352]) {
  size_t dir = (size_t)(strrchr(i->owner_path, '/') - i->owner_path);
  snprintf(path, 4352, "%.*s/upgrade/%s", (int)dir, i->owner_path, name);
}
static int upgrade_copy(const char *from, const char *to, bool executable) {
  size_t size;
  char *data = m_read(from, 24 << 20, &size);
  if (!data)
    return -1;
  int r = m_write(to, data, size);
  free(data);
  return r || (executable && chmod(to, 0755)) ? -1 : 0;
}
static int upgrade_finish(struct installation *i, const char *journal) {
  /* Removing the journal marks commit, or completion of rollback. */
  if (unlink(journal))
    return -1;
  char path[4352];
  upgrade_path(i, "", path);
  if (remove_tree(path))
    fprintf(stderr, "SmartDNS Manager: резервные файлы обновления остались в %s\n", path);
  return 0;
}
static int upgrade_stop(struct installation *i) {
  if (m_bool(i->owner,"priority") && priority_stop(i)) return -1;
  if (run_command(i, i->panel, "stop", NULL, NULL, NULL))
    return -1;
  return run_command(i, i->m.init, "stop", NULL, NULL, NULL);
}
static int upgrade_start(struct installation *i) {
  return run_command(i, i->m.init, "start", NULL, NULL, NULL) ||
         (m_bool(i->owner,"priority") && priority_start(i)) ||
         run_command(i, i->panel, "start", NULL, NULL, NULL);
}
static int upgrade_rollback(struct installation *i, const char *journal) {
  const char *files[] = {i->bin, i->m.init, i->panel};
  const char *names[] = {"binary", "dns-service", "panel-service"};
  if (upgrade_stop(i))
    return -1;
  for (size_t n = 0; n < 3; ++n) {
    char path[4352];
    upgrade_path(i, names[n], path);
    if (upgrade_copy(path, files[n], true))
      return -1;
  }
  if (upgrade_copy(journal, i->owner_path, false) || upgrade_start(i))
    return -1;
  return upgrade_finish(i, journal);
}
static bool upgrade_files_match(J *installed, J *manifest, const char *const *files,
                                const char *const *package_files, size_t count) {
  for (size_t n = 0; n < count; ++n)
    if (strcmp(m_str(installed, files[n]), m_str(manifest, package_files[n])))
      return false;
  return true;
}
static int upgrade_installation(struct installation *i, const char *journal) {
  if (!owner_valid(i) || !m_bool(i->owner, "committed"))
    return m_error(&i->m, "Не найдена завершённая установка SmartDNS 0.6.x");
  if (validate_files(i, true) || validate_files(i, false))
    return -1;
  const char *files[] = {i->bin, i->m.init, i->panel};
  const char *names[] = {"binary", "dns-service", "panel-service"};
  const char *package_files[] = {"bin/smartdns-manager", "services/smartdns-dns",
                                 "services/smartdns-manager"};
  char path[4352];
  snprintf(path, sizeof(path), "%s/manifest.json", i->package);
  J *manifest = m_json_file(path);
  if (!manifest)
    return m_error(&i->m, "Нет списка контрольных сумм пакета");
  if (!strcmp(m_str(i->owner, "version"), SMARTDNS_VERSION) &&
      upgrade_files_match(m_get(i->owner, "files"), manifest, files, package_files, 3)) {
    json_object_put(manifest);
    puts("SmartDNS Manager " SMARTDNS_VERSION " уже установлен.");
    return 0;
  }
  snprintf(i->m.address, sizeof(i->m.address), "%s", m_str(i->owner, "target"));
  char system[320];
  snprintf(system, sizeof(system), "%.*s:53",
           (int)(strrchr(i->m.address, ':') - i->m.address), i->m.address);
  /* Require the same working system DNS path after the update, if present before it. */
  const bool verify_system = !m_bool(i->owner,"priority") && !m_verify(&i->m, system);
  *i->m.error = 0;
  J *hashes = json_object_new_object();
  for (size_t n = 0; n < 3; ++n) {
    upgrade_path(i, names[n], path);
    if (upgrade_copy(files[n], path, false)) {
      json_object_put(hashes);
      json_object_put(manifest);
      return m_error(&i->m, "Не удалось создать резервную копию программы");
    }
    m_text(hashes, files[n], m_str(manifest, package_files[n]));
  }
  json_object_put(manifest);
  if (upgrade_copy(i->owner_path, journal, false)) {
    json_object_put(hashes);
    return m_error(&i->m, "Не удалось сохранить журнал обновления");
  }
  int failed = upgrade_stop(i);
  for (size_t n = 0; n < 3 && !failed; ++n)
    failed = copy_file(i, package_files[n], files[n]);
  m_add(i->owner, "files", hashes);
  m_text(i->owner, "version", SMARTDNS_VERSION);
  if (!failed && !upgrade_start(i) && !m_verify(&i->m, NULL) &&
      (!verify_system || !m_verify(&i->m, system)) &&
      !m_json_save(i->owner_path, i->owner) && !upgrade_finish(i, journal)) {
    puts("SmartDNS Manager обновлён до " SMARTDNS_VERSION ". Настройки и правила сохранены.");
    return 0;
  }
  char error[512];
  snprintf(error, sizeof(error), "%s", *i->m.error ? i->m.error : "ошибка замены или запуска служб");
  return m_error(&i->m, "Обновление отменено: %s. %s", error,
                 upgrade_rollback(i, journal) ?
                     "Повторите команду обновления для восстановления предыдущей версии" :
                     "Предыдущая версия восстановлена");
}
static int recover_install(struct installation *i) {
  if (!owner_valid(i))
    return m_error(&i->m, "Неверный журнал прерванной установки");
  const char *paths[] = {i->bin, i->m.init, i->panel};
  J *files = m_get(i->owner, "files");
  for (size_t n = 0; n < 3; n++) {
    struct stat st;
    if (lstat(paths[n], &st)) {
      if (errno == ENOENT)
        continue;
      return -1;
    }
    const char *wanted = m_str(files, paths[n]);
    size_t size;
    char *data = m_read(paths[n], 24 << 20, &size);
    char hash[65];
    if (data)
      m_hash(data, size, hash);
    bool valid = data && strlen(wanted) == 64 && !strcmp(wanted, hash);
    free(data);
    if (!valid)
      return m_error(&i->m, "Файл прерванной установки изменён: %s", paths[n]);
  }
  if (m_bool(i->owner, "dns_touched") && restore_original_dns(i, true))
    return -1;
  if (!access(i->panel, X_OK))
    run_command(i, i->panel, "stop", NULL, NULL, NULL);
  if (!access(i->m.init, X_OK))
    if (run_command(i, i->m.init, "stop", NULL, NULL, NULL))
      return -1;
  if (cleanup(i))
    return m_error(&i->m, "Не удалось убрать прерванную установку");
  return m_error(&i->m, "Прерванная установка отменена, исходный DNS "
                        "восстановлен. Повторите чистую установку.");
}
/* Keep the old ownership record until the previous route is detached.
 * A retry after interruption can repeat the detach operation safely. */
static int priority_prepare(struct installation *i) {
  struct stat st;
  if (!lstat(SDM_PRIORITY_INIT,&st) || errno!=ENOENT)
    return m_error(&i->m,"Место службы приоритета занято");
  int fd=socket(AF_INET,SOCK_STREAM,0);
  struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(8853),
                            .sin_addr={htonl(INADDR_LOOPBACK)}};
  int one=1;
  bool busy=fd<0 || setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)) ||
            bind(fd,(struct sockaddr *)&local,sizeof(local)) || listen(fd,1);
  if (fd>=0) close(fd);
  if (busy) return m_error(&i->m,"Порт локального DoT 127.0.0.1:8853 занят");
  return m_priority_preflight(&i->m);
}
static int priority_identity(struct installation *i) {
  char pin[45];
  if (m_priority_identity(pin)) return m_error(&i->m,"Не удалось подготовить сертификат локального DoT");
  m_text(i->owner,"priority_pin",pin);
  return 0;
}
static bool priority_ready(void) {
  for (unsigned attempt=0;attempt<30;attempt++) {
    J *status=json_object_new_object();
    if (!status) return false;
    m_priority_status(status);
    const char *route=m_str(status,"dot_priority");
    bool active=!strcmp(route,"active") || !strcmp(route,"mixed");
    json_object_put(status);
    if (active) return true;
    sleep(1);
  }
  return false;
}
static int finish_home_conversion(struct installation *i) {
  if (home_route(i,false)) return -1;
  m_flag(i->owner,"home_profile",false);
  m_flag(i->owner,"registration_only",false);
  json_object_object_del(i->owner,"priority_home_detach_pending");
  return m_json_save(i->owner_path,i->owner);
}
/* Journal ownership before changing routing. Save the plain registration
 * change before the watchdog creates its runtime-only DoT entry. */
static int undo_auto_priority(struct installation *i) {
  if ((!m_bool(i->owner,"home_profile") && register_plain(i,true)) || priority_remove(i)) return -1;
  json_object_object_del(i->owner,"auto_priority_pending");
  if (m_bool(i->owner,"priority_restore_off")) m_flag(i->owner,"priority",false);
  else json_object_object_del(i->owner,"priority");
  json_object_object_del(i->owner,"priority_restore_off");
  json_object_object_del(i->owner,"priority_pin");
  m_flag(i->owner,"registration_only",true);
  return m_json_save(i->owner_path,i->owner);
}
static bool probe_reserve_table(struct installation *i, FILE *f) {
  char line[512],address[160],domain[256],label[128];
  struct ifaddrs *interfaces=NULL;
  getifaddrs(&interfaces);
  J *system=m_recovery_endpoints(m_str(i->owner,"target"),interfaces);
  if (interfaces) freeifaddrs(interfaces);
  bool ok=false;
  uint64_t deadline=dns_now_ms()+10000;
  while (!ok && dns_now_ms()<deadline && fgets(line,sizeof(line),f)) {
    int fields=sscanf(line," dns_server = %159s %255s # %127s",address,domain,label);
    if (fields<2 || strcmp(domain,".") || !strcmp(address,m_str(i->owner,"target")) ||
        !strcmp(address,SDM_PRIORITY_ENDPOINT) ||
        (fields==3 && !strcmp(label,SDM_PRIORITY_ENDPOINT "@" SDM_PRIORITY_NAME))) continue;
    char endpoint[192];
    const char *colon=strchr(address,':');
    if (!colon) snprintf(endpoint,sizeof(endpoint),"%s:53",address);
    else if (*address!='[' && strchr(colon+1,':')) snprintf(endpoint,sizeof(endpoint),"[%s]:53",address);
    else snprintf(endpoint,sizeof(endpoint),"%s",address);
    if (!m_contains(system,endpoint)) ok=!plain_probe(endpoint);
  }
  json_object_put(system);
  return ok;
}
static bool independent_dns(struct installation *i) {
  FILE *f=fopen("/var/ndnproxymain.conf","r");
  if (!f) return false;
  bool ok=probe_reserve_table(i,f);
  fclose(f);
  return ok;
}
static bool auto_priority_eligible(struct installation *i) {
  return i->keenetic && !m_get(i->owner,"priority") &&
         m_bool(i->owner,"registration_only") && !m_bool(i->owner,"home_profile");
}
static int enable_priority(struct installation *i, bool requested) {
  const char *reason=NULL;
  bool home=m_bool(i->owner,"home_profile");
  for (unsigned attempt=0;attempt<2;attempt++) {
    if (attempt) sleep(2);
    if (priority_prepare(i)) reason=i->m.error;
    else if (!home && registration_present(i)!=1) reason="нет действующей регистрации SmartDNS";
    else if (!independent_dns(i)) reason="не подтверждён независимый резервный DNS";
    else { reason=NULL; break; }
  }
  if (!reason && priority_identity(i)) reason=i->m.error;
  if (reason) {
    if (requested) {
      if (reason != i->m.error) m_error(&i->m,"%s",reason);
      return -1;
    }
    syslog(LOG_NOTICE,"Приоритет SmartDNS пропущен: %s",reason);
    fprintf(stderr,"Приоритет SmartDNS пропущен: %s. Сохранён прежний DNS.\n",
            reason);
    return 0;
  }
  if (m_get(i->owner,"priority")) m_flag(i->owner,"priority_restore_off",true);
  m_flag(i->owner,"priority",true);
  m_flag(i->owner,"auto_priority_pending",true);
  if (m_json_save(i->owner_path,i->owner)) return -1;
  if ((home || !register_plain(i,false)) && !priority_start(i) && priority_ready()) {
    J *finished=m_copy(i->owner);
    if (finished) {
      if (home) m_flag(finished,"priority_home_detach_pending",true);
      else m_flag(finished,"registration_only",false);
      json_object_object_del(finished,"auto_priority_pending");
      json_object_object_del(finished,"priority_restore_off");
      int commit=m_json_save(i->owner_path,finished);
      if (!commit) {
        json_object_put(i->owner);
        i->owner=finished;
        if (home && finish_home_conversion(i)) return -1;
        puts("Приоритет SmartDNS включён через локальный DoT.");
        return 0;
      }
      json_object_put(finished);
    }
  }
  if (undo_auto_priority(i)) return m_error(&i->m,"Не завершено восстановление DNS после перехода на DoT");
  if (requested) return m_error(&i->m,"Локальный DoT не подтверждён. Восстановлен обычный DNS.");
  fputs("Локальный DoT не подтверждён. Сохранён прежний DNS.\n",stderr);
  return 0;
}
static int set_priority_choice(struct installation *i, bool enabled) {
  if (!owner_valid(i) || !m_bool(i->owner,"committed"))
    return m_error(&i->m,"Не найдена завершённая установка SmartDNS Manager");
  if (m_bool(i->owner,"auto_priority_pending") && undo_auto_priority(i)) return -1;
  if (m_bool(i->owner,"home_profile") ||
      (!m_bool(i->owner,"priority") && !m_bool(i->owner,"registration_only")))
    return m_error(&i->m,"Для переключения нужен обычный системный профиль с сохранённым штатным DNS");
  if (enabled == m_bool(i->owner,"priority")) {
    if (m_get(i->owner,"priority")) return 0;
    m_flag(i->owner,"priority",false);
    return m_json_save(i->owner_path,i->owner);
  }
  if (enabled) return enable_priority(i,true);
  /* Restore the plain registration before removing the managed DoT. */
  m_flag(i->owner,"priority_restore_off",true);
  m_flag(i->owner,"auto_priority_pending",true);
  if (m_json_save(i->owner_path,i->owner)) return -1;
  return undo_auto_priority(i);
}
int m_install_main(int argc, char **argv) {
  struct installation *i = calloc(1, sizeof(*i));
  if (!i)
    return 1;
  i->lockfd = -1;
  bool removing = argc > 1 && !strcmp(argv[1], "uninstall"), yes = false;
  bool home_profile = false, pin_clients = false, priority = false;
  bool sync_clients = argc > 1 && !strcmp(argv[1],"home-clients");
  bool updating = argc > 1 && !strcmp(argv[1], "update");
  i->keenetic = access("/etc/openwrt_release", F_OK) != 0;
  bool setting = argc > 1 && !strcmp(argv[1],"priority-setting");
  if (setting && (!i->keenetic || argc!=3 || (strcmp(argv[2],"on") && strcmp(argv[2],"off")))) {
    free(i);
    return 2;
  }
  const char *lan = "", *platform = "";
  snprintf(i->package, sizeof(i->package), ".");
  for (int n = setting ? argc : 2; n < argc; n++) {
    if (!strcmp(argv[n], "--package") && n + 1 < argc)
      snprintf(i->package, sizeof(i->package), "%s", argv[++n]);
    else if (!strcmp(argv[n], "--lan-ip") && n + 1 < argc)
      lan = argv[++n];
    else if (!strcmp(argv[n], "--platform") && n + 1 < argc)
      platform = argv[++n];
    else if (!strcmp(argv[n], "--priority"))
      priority = true;
    else if (!strcmp(argv[n], "--home-profile"))
      home_profile = true;
    else if (!strcmp(argv[n], "--home-clients"))
      pin_clients = true;
    else if (!strcmp(argv[n], "--yes"))
      yes = true;
    else {
      fprintf(stderr, "Неизвестный параметр установщика: %s\n", argv[n]);
      free(i);
      return 2;
    }
  }
  if (*platform) {
    if (!strcmp(platform, "keenetic"))
      i->keenetic = true;
    else if (!strcmp(platform, "openwrt"))
      i->keenetic = false;
    else {
      free(i);
      return 2;
    }
  }
  if ((priority && (!i->keenetic || home_profile || removing || sync_clients)) ||
      (pin_clients && !home_profile) || (sync_clients && (argc != 2 || !i->keenetic)) ||
      (home_profile && (!i->keenetic || updating || removing))) { free(i); return 2; }
  snprintf(i->m.dir, sizeof(i->m.dir), "%s",
           i->keenetic ? "/opt/etc/smartdns-manager" : "/etc/smartdns-manager");
  snprintf(i->m.conf, sizeof(i->m.conf), "%s",
           i->keenetic ? "/opt/etc/smartdns.conf" : "/etc/smartdns.conf");
  snprintf(i->m.init, sizeof(i->m.init), "%s",
           i->keenetic ? "/opt/etc/init.d/S56smartdns-dns"
                       : "/etc/init.d/smartdns-dns");
  snprintf(i->panel, sizeof(i->panel), "%s",
           i->keenetic ? "/opt/etc/init.d/S57smartdns-manager"
                       : "/etc/init.d/smartdns-manager");
  snprintf(i->bin, sizeof(i->bin), "%s",
           i->keenetic ? "/opt/sbin/smartdns-manager"
                       : "/usr/sbin/smartdns-manager");
  snprintf(i->owner_path, sizeof(i->owner_path), "%s",
           i->keenetic ? "/opt/var/lib/smartdns-manager-install/owner.json"
                       : "/etc/smartdns-manager-install/owner.json");
  int result = -1;
  bool changed = false;
  if (geteuid() != 0) {
    m_error(&i->m, "Запустите установку от root");
    goto done;
  }
  mkdir(i->keenetic ? "/opt/var/lock" : "/var/lock", 0700);
  i->lockfd = open(i->keenetic ? "/opt/var/lock/smartdns-manager-install.lock"
                               : "/var/lock/smartdns-manager-install.lock",
                   O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (i->lockfd < 0 || flock(i->lockfd, LOCK_EX | LOCK_NB)) {
    m_error(&i->m, "Другая операция установки уже выполняется");
    goto done;
  }
  i->lock_held = true;
  if (i->keenetic && access("/opt/etc/init.d/rc.func", F_OK)) {
    m_error(&i->m, "Entware не установлен");
    goto done;
  }
  if (!i->keenetic && (access("/etc/openwrt_release", F_OK) ||
                       access("/etc/init.d/dnsmasq", X_OK))) {
    m_error(&i->m, "Нужен OpenWrt с dnsmasq");
    goto done;
  }
  char journal[4352];
  upgrade_path(i, "owner.json", journal);
  if (setting) {
    if (!access(journal,F_OK)) m_error(&i->m,"Сначала завершите обновление менеджера");
    else {
      i->owner=m_json_file(i->owner_path);
      result=set_priority_choice(i,!strcmp(argv[2],"on"));
    }
    goto done;
  }
  if (!access(journal, F_OK) && upgrade_rollback(i, journal)) {
    m_error(&i->m, "Не удалось восстановить предыдущую версию после прерванного обновления");
    goto done;
  }
  i->owner = m_json_file(i->owner_path);
  if (i->owner && owner_valid(i) && !m_bool(i->owner, "committed")) {
    recover_install(i);
    goto done;
  }
  if (owner_valid(i) && m_bool(i->owner,"auto_priority_pending") && undo_auto_priority(i)) goto done;
  if (owner_valid(i) && m_bool(i->owner,"priority_home_detach_pending") && finish_home_conversion(i)) goto done;
  if (sync_clients) {
    if (!owner_valid(i) || !m_bool(i->owner,"committed") || !m_bool(i->owner,"home_profile"))
      m_error(&i->m,"Требуется установка с домашним профилем");
    else result = home_clients(i,false);
    goto done;
  }
  if (updating) {
    result = upgrade_installation(i, journal);
    if (!result && priority) {
      if (m_bool(i->owner,"priority")) result=priority_start(i);
      else if (m_bool(i->owner,"registration_only")) result=enable_priority(i,true);
      else result=m_error(&i->m,"Для перехода требуется установка с сохранённым штатным DNS");
    }
    else if (!result && auto_priority_eligible(i)) result=enable_priority(i,false);
    goto done;
  }
  if (removing) {
    if (!yes) {
      m_error(&i->m, "Для полного удаления укажите --yes");
      goto done;
    }
    if (!owner_valid(i)) {
      m_error(&i->m, "Собственная чистая установка не найдена");
      goto done;
    }
    snprintf(i->m.address, sizeof(i->m.address), "%s",
             m_str(i->owner, "target"));
    char *port = strrchr(i->m.address, ':');
    if (!port) {
      m_error(&i->m, "Повреждён журнал установки");
      goto done;
    }
    if (validate_files(i, true))
      goto done;
    if (restore_original_dns(i, false))
      goto done;
    if (stop_services(i) || cleanup(i))
      goto done;
    puts("SmartDNS Manager полностью удалён. Исходные настройки DNS "
         "восстановлены.");
    result = 0;
    goto done;
  }
  const char *occupied[] = {i->bin,   i->m.conf, i->m.init,
                            i->panel, i->m.dir,  i->owner_path};
  for (size_t n = 0; n < 6; n++) {
    struct stat occupied_stat;
    if (!lstat(occupied[n], &occupied_stat)) {
      m_error(&i->m,
              "Место занято: %s. Для установленной версии 0.6.x используйте --update.",
              occupied[n]);
      goto done;
    }
  }
  if (i->keenetic) {
    uint8_t ip[4];
    if (inet_pton(AF_INET, lan, ip) != 1 || !ip[0] || ip[0] == 127 ||
        ip[0] >= 224) {
      m_error(&i->m, "Нужен LAN IPv4 роутера");
      goto done;
    }
    snprintf(i->m.address, sizeof(i->m.address), "%s:5354", lan);
  } else
    snprintf(i->m.address, sizeof(i->m.address), "127.0.0.1:5354");
  if (free_port(5354) || free_port(8092)) {
    m_error(&i->m, "Порт 5354 или 8092 занят");
    goto done;
  }
  if (validate_files(i, false))
    goto done;
  char package_meta[4352];
  snprintf(package_meta, sizeof(package_meta), "%s/platform.txt", i->package);
  size_t pn;
  char *meta = m_read(package_meta, 128, &pn);
  if (!meta || strncmp(meta, i->keenetic ? "keenetic " : "openwrt ",
                       i->keenetic ? 9 : 8)) {
    free(meta);
    m_error(&i->m, "Пакет для другой платформы");
    goto done;
  }
  free(meta);
  /* The package launcher already exercises its ABI; retain an architecture
   * check for direct CLI use. */
  const char *architecture =
#if defined(__aarch64__)
      "arm64";
#elif defined(__arm__)
      "armv7";
#elif defined(__mips__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
      "mipsle";
#elif defined(__mips__)
      "mips";
#else
      "amd64";
#endif
  meta = m_read(package_meta, 128, &pn);
  char package_platform[32], package_arch[32];
  bool arch_ok =
      meta && sscanf(meta, "%31s %31s", package_platform, package_arch) == 2 &&
      !strcmp(package_arch, architecture);
  free(meta);
  if (!arch_ok) {
    m_error(&i->m, "Пакет для другого процессора");
    goto done;
  }
  struct statvfs fs;
  const char *fs_path = i->keenetic ? "/opt" : "/usr/sbin";
  if (statvfs(fs_path, &fs) ||
      (uint64_t)fs.f_bavail * fs.f_frsize < 6ULL << 20) {
    m_error(&i->m, "Нужно не менее 6 МиБ свободного места");
    goto done;
  }
  i->owner = json_object_new_object();
  m_text(i->owner, "product", "SmartDNS Manager");
  m_text(i->owner, "layout", "c11-clean-v1");
  m_text(i->owner, "version", SMARTDNS_VERSION);
  m_text(i->owner, "platform", i->keenetic ? "keenetic" : "openwrt");
  m_text(i->owner, "target", i->m.address);
  if (i->keenetic) {
    if (home_profile && home_prepare(i,lan)) goto done;
    if (priority && priority_prepare(i)) goto done;
    if (priority && !independent_dns(i)) {
      m_error(&i->m,"Не подтверждён независимый резервный DNS для локального DoT");
      goto done;
    }
    m_flag(i->owner,"priority",priority);
    m_flag(i->owner, "registration_only", !priority);
    if (registration_present(i) != 0) {
      m_error(
          &i->m,
          "Не удалось подтвердить, что адрес SmartDNS свободен в KeeneticOS");
      goto done;
    }
  }
  char manifest_path[4352];
  snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
           i->package);
  J *manifest = m_json_file(manifest_path),
    *expected_files = json_object_new_object();
  const char *from[] = {"bin/smartdns-manager", "services/smartdns-dns",
                        "services/smartdns-manager"};
  const char *to[] = {i->bin, i->m.init, i->panel};
  for (size_t n = 0; n < 3; n++)
    m_text(expected_files, to[n], m_str(manifest, from[n]));
  if (manifest)
    json_object_put(manifest);
  m_add(i->owner, "files", expected_files);
  if (!i->keenetic) {
    if (capture_dns(i) || verify_original_dns(i))
      goto done;
    const char *recovery[] = {"1.1.1.1:53", "77.88.8.8:53", "8.8.8.8:53"};
    J *checks = json_object_new_object();
    for (unsigned n = 0; n < 3; n++) {
      unsigned transports = recovery_probe(recovery[n]);
      J *entry = json_object_new_object();
      m_flag(entry, "udp", (transports & 1) != 0);
      m_flag(entry, "tcp", (transports & 2) != 0);
      m_add(checks, recovery[n], entry);
    }
    m_add(i->owner, "recovery_transports", checks);
  }
  if (m_json_save(i->owner_path, i->owner))
    goto done;
  changed = true;
  if (priority && priority_identity(i)) goto rollback;
  if (copy_file(i, "bin/smartdns-manager", i->bin) ||
      copy_file(i, "services/smartdns-dns", i->m.init) ||
      copy_file(i, "services/smartdns-manager", i->panel))
    goto rollback;
  char seed[4352];
  snprintf(seed, sizeof(seed), "%s/seed/russiafancy.hosts", i->package);
  char *init_args[] = {i->bin,   "init", "--data", i->m.dir,
                       "--seed", seed,   NULL};
  if (m_exec(i->bin, init_args, NULL, 30))
    goto rollback;
  snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
           i->package);
  manifest = m_json_file(manifest_path);
  if (!manifest)
    goto rollback;
  {
    json_object_object_foreach(manifest, relative, checksum) {
      (void)checksum;
      if (strcmp(relative, "LICENSE") && strncmp(relative, "licenses/", 9) &&
          strncmp(relative, "certificates/", 13))
        continue;
      char source[4352], destination[4096];
      snprintf(source, sizeof(source), "%s/%s", i->package, relative);
      m_path(&i->m, destination, relative);
      size_t size;
      char *contents = m_read(source, 2 << 20, &size);
      int failed = contents ? m_write(destination, contents, size) : -1;
      free(contents);
      if (failed) {
        json_object_put(manifest);
        goto rollback;
      }
    }
  }
  json_object_put(manifest);
  struct buffer conf = {0};
  m_printf(&conf,
           "# SmartDNS Manager " SMARTDNS_VERSION
           "\nlisten %s\nhosts %s/active.hosts\ndns_profile "
           "normal\ngateway_local true\ngateway_fallback false\n",
           i->m.address, i->m.dir);
  const char *initial = getenv("SDM_INITIAL_UPSTREAM");
  if (initial && *initial) {
    struct upstream server;
    if (strpbrk(initial, "\r\n\t ") || upstream_init(&server, initial)) {
      free(conf.data);
      m_error(&i->m, "Неверный начальный DNS URL");
      goto rollback;
    }
    upstream_free(&server);
    m_printf(&conf, "upstream %s\n", initial);
  } else {
    m_printf(&conf, "upstream %s\n", SDM_DEFAULT_UPSTREAM);
    for (size_t n = 0; n < sizeof(sdm_default_fallbacks) / sizeof(*sdm_default_fallbacks); n++)
      m_printf(&conf, "fallback %s\n", sdm_default_fallbacks[n]);
  }
  bootstrap_config(i, &conf);
  m_printf(&conf, "cache_size 4096\nmin_ttl 60\nmax_ttl 86400\nlog info\n");
  int saved = m_write(i->m.conf, conf.data, conf.size);
  free(conf.data);
  if (saved)
    goto rollback;
  J *files = json_object_new_object();
  const char *installed[] = {i->bin, i->m.init, i->panel};
  for (unsigned n = 0; n < 3; n++) {
    size_t size;
    char *data = m_read(installed[n], 24 << 20, &size);
    if (!data) {
      json_object_put(files);
      goto rollback;
    }
    char hash[65];
    m_hash(data, size, hash);
    free(data);
    m_text(files, installed[n], hash);
  }
  m_add(i->owner, "files", files);
  if (m_json_save(i->owner_path, i->owner))
    goto rollback;
  if (!i->keenetic && (run_command(i, i->m.init, "enable", NULL, NULL, NULL) ||
                       run_command(i, i->panel, "enable", NULL, NULL, NULL)))
    goto rollback;
  if (m_service(&i->m, "start") || m_verify(&i->m, NULL))
    goto rollback;
  if (home_profile && !resolver_answers(i->m.address)) {
    m_error(&i->m,"Внешний DNS не отвечает через SmartDNS. Профиль домашней сети не изменён. Укажите рабочий сервер через SDM_INITIAL_UPSTREAM.");
    goto rollback;
  }
  if (!i->keenetic) {
    bool dns_ok = false;
    for (unsigned n = 0; n < 3; n++) {
      if (!plain_probe(i->m.address)) {
        dns_ok = true;
        break;
      }
    }
    if (!dns_ok) {
      m_error(&i->m, "Внешние DNS-серверы не отвечают");
      goto rollback;
    }
  }
  m_flag(i->owner, "dns_touched", true);
  if (m_json_save(i->owner_path, i->owner) || route_dns(i, true) ||
      (pin_clients && home_clients(i,false)))
    goto rollback;
  if (priority && !priority_ready()) {
    m_error(&i->m,"Keenetic не подтвердил маршрут через локальный DoT");
    goto rollback;
  }
  char system[320];
  snprintf(system, sizeof(system), "%s:53", i->keenetic ? lan : "127.0.0.1");
  if (!home_profile && !priority && m_verify(&i->m, system)) {
    if (!i->keenetic) {
      m_error(&i->m, "Системный DNS обходит SmartDNS; установка отменена");
      goto rollback;
    }
    fprintf(stderr, "SmartDNS зарегистрирован. Штатный DNS пока не подтвердил "
                    "передачу запросов в SmartDNS. Проверьте настройки DoH/DoT "
                    "и других DNS в KeeneticOS.\n");
  }
  if (run_command(i, i->panel, "start", NULL, NULL, NULL))
    goto rollback;
  m_flag(i->owner, "committed", true);
  if (m_json_save(i->owner_path, i->owner))
    goto rollback;
  printf("SmartDNS Manager " SMARTDNS_VERSION
         " установлен. Панель: http://%s:8092/\n",
         i->keenetic ? lan : "LAN_IP");
  result = 0;
  goto done;
rollback: {
  char failure[512];
  snprintf(failure, sizeof(failure), "%s",
           *i->m.error ? i->m.error : "ошибка запуска");
  bool restored = !m_bool(i->owner, "dns_touched") || !restore_original_dns(i, true);
  if (restored && !stop_services(i))
    cleanup(i);
  m_error(&i->m, "Установка отменена: %s%s", failure,
          restored ? "; исходный DNS восстановлен"
                   : "; восстановите DNS по журналу owner.json");
}
done:
  if (result)
    fprintf(stderr, "SmartDNS Manager: %s\n",
            *i->m.error ? i->m.error : "операция не выполнена");
  if (result && changed && !access(i->owner_path, F_OK))
    fprintf(stderr, "Журнал установки: %s\n", i->owner_path);
  if (i->owner)
    json_object_put(i->owner);
  if (i->lockfd >= 0) {
    close(i->lockfd);
  }
  free(i);
  return result ? 1 : 0;
}
