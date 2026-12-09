/* SPDX-License-Identifier: MIT */
#ifndef SDM_PRIORITY_H
#define SDM_PRIORITY_H
#include "manager.h"
#define SDM_PRIORITY_INIT "/opt/etc/init.d/S55smartdns-priority"
#define SDM_PRIORITY_OWNER "/opt/var/lib/smartdns-manager-install/owner.json"
#define SDM_PRIORITY_PEM "/opt/var/lib/smartdns-manager-install/priority.pem"
#define SDM_PRIORITY_NAME "sdm-dot.home.arpa"
int m_ndm_command(struct manager *, const char *, struct buffer *);
#define SDM_PRIORITY_ENDPOINT "127.0.0.1:8853"
void m_priority_status(J *);
int m_priority_identity(char pin[45]);
int m_priority_preflight(struct manager *);
int m_priority_main(const char *);
#endif
