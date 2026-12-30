#!/bin/bash
# SPDX-License-Identifier: MIT
# Run from the project root on Linux. Real watchdog, simulated UCI and DNS health.
set -eu
test -x work/build/amd64/smartdns-core
unshare -nm --propagation private bash -e <<'SH'
ip link set lo up
test "$(readlink -f /var/run)" = /run
test "$(readlink -f /var/lock)" = /run/lock
for path in /etc /run /sbin /tmp; do mount -t tmpfs -o size=8m tmpfs $path;done
mkdir -p /etc/{smartdns-manager,smartdns-manager-install,init.d,config} /run/lock
touch /etc/openwrt_release /etc/config/dhcp
echo 0 >/tmp/mode
echo 'dns_profile normal' >/etc/smartdns.conf
echo '1.0.0.1 test.snapshot.smartdns.example.com' >/etc/smartdns-manager/active.hosts
echo '{"product":"SmartDNS Manager","layout":"c11-clean-v1","platform":"openwrt","target":"127.0.0.1:5354","committed":true,"wrt_shared":true,"servers":["9.9.9.9"]}' >/etc/smartdns-manager-install/owner.json
echo '9.9.9.9 127.0.0.1#5354' >/tmp/list
cat >/sbin/uci <<'CMD'
#!/bin/sh
set -e
if [ "$2" = get ] || [ "$2" = show ]; then set -- -q -c x -t y "$2" "$3"; fi
echo "$6 $7" >>/tmp/log
case "$6:$7" in
 get:*.server) [ ! -e /tmp/read-error ] && cat /tmp/list;;
 show:*) exit 1;;
 get:*.noresolv) cat /tmp/mode;;
 set:*.noresolv=*) echo "${7#*=}" >/tmp/mode;touch /tmp/delta;;
 get:*) echo dnsmasq;;
 add_list:*) echo " ${7#*=}" >>/tmp/list; touch /tmp/delta;;
 del_list:*) for addr in $(cat /tmp/list); do [ "$addr" = "${7#*=}" ] || echo "$addr"; done >/tmp/new;mv /tmp/new /tmp/list;touch /tmp/delta;;
 changes:*) if [ -f /tmp/delta ];then echo changed;fi;;
 commit:*) rm -f /tmp/delta;;
 *) exit 1;;
esac
CMD
printf '#!/bin/sh\necho reload >>/tmp/log\n' >/etc/init.d/dnsmasq
chmod +x /sbin/uci /etc/init.d/dnsmasq
python3 -u - <<'PY'
import os,socket,subprocess,threading,struct,time
from pathlib import Path
hits=[]
health=b'up'
def responder(k):
 s=socket.socket(socket.AF_UNIX if k=='ipc' else socket.AF_INET,socket.SOCK_DGRAM if k=='udp' else socket.SOCK_STREAM)
 s.bind('/etc/smartdns.conf.sock' if k=='ipc' else ('127.0.0.1',5354))
 if k!='udp':s.listen()
 while True:
  if k=='udp':q,a=s.recvfrom(1024)
  else:
   c,_=s.accept()
   if k=='tcp':
    with c.makefile('rb') as f:
     q=f.read(int.from_bytes(f.read(2),'big'))
   else:
    q=c.recv(4096)
  if k=='ipc':
   hits.append(time.monotonic())
   v=b'{"stock_allowed":true,"state":"%s"}'%health
   c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n'%len(v)+v);c.close();continue
  end=q.index(b'\0',12)+5
  r=q[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+q[12:end]+struct.pack('!HHHIH4B',49164,1,1,60,4,1,0,0,1)
  if k=='udp':s.sendto(r,a)
  else:c.sendall(struct.pack('!H',len(r))+r);c.close()
for k in ['udp','tcp','ipc']:threading.Thread(target=responder,args=(k,),daemon=True).start()
time.sleep(.2)
state=Path('/run/smartdns-dnsmasq.state');servers=Path('/tmp/list');log=Path('/tmp/log')
p=subprocess.Popen(['work/build/amd64/smartdns-core','openwrt-watch'])
try:
 for _ in range(135):
  if state.exists():break
  time.sleep(.1)
 assert state.read_text()=='mixed'
 local='127.0.0.1#5354'
 foreign=['1.1.1.1','/lan/10.1.2.3','127.0.0.1#5355']
 assert 'add_list' not in log.read_text()
 time.sleep(.3)
 servers.write_text(' '.join(foreign))
 start=time.monotonic()
 def wait_state(mode,expected,seconds):
  end=time.monotonic()+seconds
  while time.monotonic()<end:
   assert p.poll() is None
   if state.exists() and state.read_text()==mode and servers.read_text().split()==expected and not Path('/run/smartdns-dnsmasq-reload').exists():
    return
   time.sleep(.025)
  raise AssertionError((servers.read_text(),log.read_text(),hits))
 wait_state('mixed',foreign+[local],60)
 print('OpenWrt restored in',round(time.monotonic()-start,3),'s')
 assert log.read_text().count('reload')==1
 health=b'down'
 wait_state('fallback',foreign,13)
 time.sleep(5.2)
 assert servers.read_text().split()==foreign
 health=b'up'
 Path('/tmp/read-error').touch()
 time.sleep(16)
 assert servers.read_text().split()==foreign and not state.exists()
 Path('/tmp/read-error').unlink()
 wait_state('mixed',foreign+[local],8)
 calls=log.read_text()
 assert calls.count('add_list')==2 and calls.count('reload')==3
 assert 'noresolv' not in calls
 print('OpenWrt: manual removal, fallback, read error and recovery passed')
 mode=Path('/tmp/mode')
 def priority(value):
  subprocess.run(['work/build/amd64/smartdns-core','priority-setting',value],check=True)
 priority('on')
 assert state.read_text()=='active' and mode.read_text().strip()=='1'
 assert servers.read_text().split()==foreign[1:2]+[local]
 # Post-install edits must survive both ordinary and exclusive checks.
 servers.write_text(' '.join(foreign[1:2]))
 start=time.monotonic()
 wait_state('active',foreign[1:2]+[local],60)
 print('Exclusive restored in',round(time.monotonic()-start,3),'s')
 priority('off')
 assert sorted(servers.read_text().split())==sorted(foreign+[local])
 assert mode.read_text().strip()=='0'
 priority('on')
 mode.write_text('0')
 replacement=['8.8.4.4','/lan/10.1.2.3',local]
 servers.write_text(' '.join(replacement))
 priority('off')
 assert servers.read_text().split()==replacement and mode.read_text()=='0'
 subprocess.run(['work/build/amd64/smartdns-core','openwrt-release'],check=True)
 assert servers.read_text().split()==replacement[:-1] and mode.read_text()=='0'
 print('Priority, custom servers, domain routes, noresolv and release passed')
finally:
 p.terminate()
 p.wait(timeout=5)
PY
SH
