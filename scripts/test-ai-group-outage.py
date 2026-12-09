#!/usr/bin/env python3
"""Exercise all four AI routes with an isolated, intermittently silent DoT server.
Run on Linux: unshare -n python3 scripts/test-ai-group-outage.py PATH_TO_BINARY
"""
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

# The AI transport requires a public address. This namespace has only loopback.
IP = '11.22.33.44'
GROUPS = {'chatgpt': 1, 'claude': 2, 'gemini': 4, 'grok': 40}
silent = threading.Event()
slow = threading.Event()
partial = threading.Event()


def question(name, kind):
    labels = b''.join(bytes([len(label)]) + label.encode() for label in name.split('.'))
    return struct.pack('!6H', 123, 256, 1, 0, 0, 0) + labels + b'\0' + struct.pack('!HH', kind, 1)


def reply(q):
    kind = int.from_bytes(q[-4:-2], 'big')
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + socket.inet_aton(IP) if kind == 1 else b''
    return q[:2] + struct.pack('!5H', 0x8180, 1, bool(answer), 0, 0) + q[12:] + answer


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        q, sock = self.request
        sock.sendto(reply(q), self.client_address)


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        with contextlib.suppress(OSError), self.server.context.wrap_socket(self.request, server_side=True) as conn:
            with conn.makefile('rb') as stream:
                while header := stream.read(2):
                    q = stream.read(int.from_bytes(header, 'big'))
                    if silent.is_set():
                        continue
                    if partial.is_set() and b'\x04test\x00' in q:
                        time.sleep(1.6)
                    if slow.is_set():
                        time.sleep(3.2)
                    data = reply(q)
                    conn.sendall(len(data).to_bytes(2, 'big') + data)


def lookup(group, i, tcp=False):
    q = question(f'q{i}.{group}.test', 28 if i % 2 else 1)
    start = time.monotonic()
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(7)
        sock.connect(('127.0.0.1', 5354))
        if tcp:
            sock.sendall(len(q).to_bytes(2, 'big') + q)
            with sock.makefile('rb') as f:
                data = f.read(int.from_bytes(f.read(2), 'big'))
        else:
            sock.send(q)
            data = sock.recv(2048)
    return data[3] & 15, time.monotonic() - start


def control(folder, method, path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(folder/'dns.conf.sock'))
        sock.sendall(f'{method} {path} HTTP/1.0\r\nContent-Length: 0\r\n\r\n'.encode())
        with sock.makefile('rb') as stream:
            header, body = stream.read().split(b'\r\n\r\n', 1)
    assert b' 200 ' in header, header
    return json.loads(body)


def partial_outage(folder, url):
    state = {p: {'url': url, 'phase': 'ready'} for p in GROUPS.values()}
    path = folder/'hosts.dns-ai.json'
    def apply():
        path.write_text(json.dumps(state))
        control(folder, 'POST', '/ai-health')
        return control(folder, 'GET', '/ai-profiles')['service_failed']

    names = list(GROUPS)
    partial.set()
    try:
        for i, name in enumerate(names):
            row = state[GROUPS[name]]
            row.update(phase='retry', reason='checking_failure', failures=1)
            assert not apply()
            row.update(phase='unavailable', reason='no_confirmed_endpoint', failures=2)
            assert apply() == {str(GROUPS[name]): True}
            for n in range(2):
                code, elapsed = lookup(name, 200+i*10+n, tcp=bool(n))
                print('partial', name, code, round(elapsed, 3), flush=True)
                assert code == 2 and elapsed < 1.2
                # The same resolver replies successfully for another AI service.
                ok, delay = lookup(names[(i+1) % len(names)], 400+i*10+n)
                assert ok == 0 and delay >= 1.5, (ok, delay)
            row.update(phase='ready', reason='reconfirmed', failures=0)
            assert not apply()
            assert lookup(name, 600+i, True)[0] == 0
    finally:
        partial.clear()


def run(binary, folder):
    cert, key = folder/'cert.pem', folder/'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=resolver.test', '-addext', 'subjectAltName=DNS:resolver.test',
                    '-out', cert, '-keyout', key], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with socketserver.UDPServer(('127.0.0.1', 0), Bootstrap) as bootstrap, socketserver.ThreadingTCPServer((IP, 0), Resolver) as tls:
        tls.daemon_threads = True
        tls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.context.load_cert_chain(cert, key)
        for server in (bootstrap, tls):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f'tls://resolver.test:{tls.server_address[1]}'
        hosts = folder/'hosts'
        hosts.write_text('# smartdns-disable-local\n' + ''.join(
            f'# smartdns-group *.{name}.test {name}\n# smartdns-group-ai {name} {profile}\n'
            for name, profile in GROUPS.items()))
        (folder/'hosts.dns-ai.json').write_text(json.dumps({p: {'url': url} for p in GROUPS.values()}))
        config = folder/'dns.conf'
        config.write_text(f'listen 127.0.0.1:5354\nhosts {hosts}\nbootstrap 127.0.0.1:{bootstrap.server_address[1]}\nca_file {cert}\nupstream {url}\n')
        proc = subprocess.Popen([binary, '-c', config])
        try:
            for _ in range(100):
                if (folder/'dns.conf.sock').exists(): break
                time.sleep(.05)
            for name in GROUPS:
                assert lookup(name, 0)[0] == 0
            time.sleep(3)  # let the initial health probes finish
            partial_outage(folder, url)
            silent.set()
            for group in ('chatgpt', 'claude'):
                code, elapsed = lookup(group, 1)
                print('detect', group, code, round(elapsed, 3), flush=True)
                assert code == 2
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as clients:
                results = list(clients.map(lambda i: lookup(list(GROUPS)[i%4], i+2, i%3==0), range(24)))
            worst = max(elapsed for _, elapsed in results)
            print('shared outage: 24 mixed UDP/TCP requests, maximum seconds:', round(worst, 3), flush=True)
            assert all(code == 2 for code, _ in results) and worst < 1.4
            silent.clear()
            slow.set()  # only a full-budget background check can restore this route
            time.sleep(34)  # allow the scheduled probe to run without client traffic
            end = time.monotonic() + 12
            while time.monotonic() < end:
                if lookup('gemini', 100)[0] == 0: break
                time.sleep(0.7)
            else: raise AssertionError('slow healthy route never recovered')
            for name in GROUPS:
                assert lookup(name, 102, True)[0] == 0
            print('all four routes restored by background probe', flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == '__main__':
    if {name for _, name in socket.if_nameindex()} != {'lo'} or os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net'):
        sys.exit('Run in an isolated network namespace with only loopback')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'address', 'add', IP+'/32', 'dev', 'lo'], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(tmp))
