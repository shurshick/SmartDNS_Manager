#!/bin/bash
# SPDX-License-Identifier: MIT
# Real DNS engine and timer. Fake ndmc and a private syslog socket.
set -eu
test -x work/build/amd64/smartdns-core
unshare -nm --propagation private bash -e <<'SH'
mount -t tmpfs -o size=8m tmpfs /opt
ip link set lo up
ip addr add 192.0.2.1/32 dev lo
mkdir -p /opt/{etc,sbin,var/lib/smartdns-manager-install,var/lock}
cat >/opt/sbin/ndmc <<'CMD'
#!/bin/sh
echo "$2" >>/opt/calls
case "$2" in
 "show ip name-server") cat /opt/servers;;
 "ip name-server 192.0.2.1:5354") printf 'server:\n address: 192.0.2.1\n port: 5354\n' >>/opt/servers;;
 *) exit 1;;
esac
CMD
chmod +x /opt/sbin/ndmc
python3 -u - <<'PY'
from pathlib import Path
import json,time,subprocess,socket,os
s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
s.bind('/opt/log')
s.settimeout(1)
subprocess.run(['mount','--bind','/opt/log','/dev/log'],check=True)
o=Path('/opt/var/lib/smartdns-manager-install/owner.json')
owner=dict(product='SmartDNS Manager',layout='c11-clean-v1',platform='keenetic',target='192.0.2.1:5354',committed=True,priority=False,registration_only=True)
o.write_text(json.dumps(owner))
conf=Path('/opt/etc/smartdns.conf')
conf.write_text("listen 192.0.2.1:5354\nhosts /opt/etc/hosts\ndnssec false\nupstream tls://8.8.8.8\n")
Path('/opt/etc/hosts').write_text('93.184.216.34 example.com\n')
servers=Path('/opt/servers')
others='server:\n address: 192.0.2.1\n port: 53\nserver:\n address: 192.0.2.2\n port: 5354\n'
servers.write_text(others)
cmd=['work/build/amd64/smartdns-core','dns','-c',str(conf)]
def start():return subprocess.Popen(cmd,env={**os.environ,'SDM_NO_NETWORK_PROBES':'1'})
def wait_for(seconds):
 t=time.monotonic()
 while time.monotonic()-t<seconds:
  if servers.read_text()!=others:
   assert servers.read_text()==others+'server:\n address: 192.0.2.1\n port: 5354\n'
   print('recovered',time.monotonic()-t,s.recv(2048).decode())
   return
  time.sleep(.02)
 print(Path('/opt/calls').read_text(),s.recv(2048).decode())
 raise AssertionError
p=start()
try:
 wait_for(6)
 time.sleep(.25)
 servers.write_text(others)
 wait_for(60)
finally:
 p.terminate();p.wait(timeout=10)
print(Path('/opt/calls').read_text())
assert Path('/opt/calls').read_text().count('\nip name-server ')==2
owner['priority']=True
o.write_text(json.dumps(owner))
servers.write_text(others)
calls=Path('/opt/calls').read_text()
p=start()
try:
 time.sleep(2)
 assert p.poll() is None and servers.read_text()==others and Path('/opt/calls').read_text()==calls
finally:p.terminate();p.wait(timeout=10)
print('PASS')
PY
SH
