#!/usr/bin/env python3
"""Exercise the actual core through public IP aliases in a private Linux namespace."""
import collections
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
import statistics
import threading
import time


def wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def question_name(packet):
    end = packet.index(b"\0", 12)
    labels = []
    pos = 12
    while pos < end:
        size = packet[pos]
        labels.append(packet[pos + 1:pos + 1 + size].decode())
        pos += size + 1
    return ".".join(labels), end + 5


def record(owner, kind, data):
    return owner + struct.pack("!HHIH", kind, 1, 60, len(data)) + data


class Fixture(socketserver.ThreadingTCPServer):
    # The default listen backlog of five can drop a burst of cold DoT handshakes.
    request_queue_size = 64
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, context, mode):
        self.address_family = socket.AF_INET6 if ":" in address else socket.AF_INET
        super().__init__((address, 0), Handler)
        self.context, self.mode = context, mode
        self.hits = collections.Counter()
        self.probe_mode = None
        self.probe_delay = 0
        self.bad_delay = 0
        self.ds = collections.Counter()
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        address, port = self.server_address[:2]
        host = f"[{address}]" if ":" in address else address
        return f"tls://{host}:{port}"

    def close(self):
        self.shutdown()
        self.server_close()
        self.thread.join()

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with self.server.context.wrap_socket(self.request, server_side=True) as conn, conn.makefile("rb") as stream:
                while True:
                    size = stream.read(2)
                    if len(size) != 2:
                        return
                    packet = stream.read(int.from_bytes(size, "big"))
                    reply = self.server.answer(packet)
                    if reply is not None:
                        conn.sendall(len(reply).to_bytes(2, "big") + reply)
        except (OSError, EOFError):
            pass


@contextlib.contextmanager
def core(command, root, cert, primary, reserves=(), rules="", logging=True, dnssec=True):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    (root / "config.json").write_text(json.dumps({"query_log_enabled": logging, "query_log_capacity": int(os.environ.get("SDM_LOG_ROWS",1024))}))
    hosts = root / "hosts"
    hosts.write_text("127.0.0.1 marker.test\n" + rules)
    conf = root / "dns.conf"
    conf.write_text(f"listen 127.0.0.1:{port}\nhosts {hosts}\nca_file {cert}\n"
                    + ("dnssec server\n" if dnssec=="server" else "" if dnssec else "dnssec false\n")
                    + "".join(f"upstream {url}\n" for url in primary)
                    + "".join(f"fallback {url}\n" for url in reserves))
    with (root / "log").open("w+") as log:
        child = subprocess.Popen(command + ["dns", "-c", str(conf)], stdout=log, stderr=log,
                                 env={**os.environ, "SDM_NO_NETWORK_PROBES": "1"})
        try:
            for _ in range(100):
                if child.poll() is not None or (root / "dns.conf.sock").exists():
                    break
                time.sleep(.02)
            assert child.poll() is None, "core failed to start"
            start=time.monotonic()
            yield port
            proc=Path(f"/proc/{child.pid}")
            rss={k:v.strip() for k,v in (line.split(":",1) for line in (proc/"status").read_text().splitlines()) if k in ("VmRSS","RssAnon","VmHWM")}
            cpu=sum(map(int,(proc/"stat").read_text().split()[13:15]))/os.sysconf("SC_CLK_TCK")
            print("Process",rss,"CPU seconds",cpu,"elapsed",round(time.monotonic()-start,3))
        except BaseException:
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise
        finally:
            child.terminate()
            child.wait(timeout=10)


def control(root, path, method="GET"):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        sock.connect(str(root / "dns.conf.sock"))
        sock.sendall(f"{method} {path} HTTP/1.1\r\nContent-Length: 0\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
        with sock.makefile("rb") as stream:
            response = stream.read()
    return json.loads(response.split(b"\r\n\r\n", 1)[1])


def main():
    binary = [arg for arg in sys.argv[2:] if not arg.startswith("--")] + [str(Path(sys.argv[1]).resolve())]
    assert not subprocess.check_output(["ip", "route", "show", "default"]).strip(), "use an isolated network namespace"
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", "8.8.8.8/32", "dev", "lo"], check=True)
    subprocess.run(["ip", "-6", "addr", "add", "2001:4860:4860::8888/128", "dev", "lo", "nodad"], check=True)
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        root = Path(work)
        cert, key = root / "cert.pem", root / "key.pem"
        # Only the disposable TLS certificate needs headroom for VM clock corrections.
        san = "IP:8.8.8.8,IP:127.0.0.1,IP:2001:4860:4860::8888"
        (root/'index').touch()
        (root/'serial').write_text('01\n')
        (root/'ca.cnf').write_text(
            '[ca]\ndefault_ca=fixture\n[fixture]\ndatabase=index\nserial=serial\n'
            'new_certs_dir=.\ndefault_md=sha256\npolicy=names\nx509_extensions=ext\n'
            '[names]\ncommonName=supplied\n[ext]\nsubjectAltName='+san+'\n')
        start = time.strftime('%Y%m%d%H%M%SZ', time.gmtime(time.time()-300))
        for args in (['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=fixture',
                      '-out', 'request.csr', '-keyout', key],
                     ['ca', '-config', 'ca.cnf', '-batch', '-selfsign', '-notext', '-keyfile', key,
                      '-in', 'request.csr', '-out', cert, '-startdate', start, '-days', '1']):
            subprocess.run(['openssl', *args], cwd=root, check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        def server(mode, address="8.8.8.8"):
            fixture = Fixture(address, ctx, mode)
            stack.callback(fixture.close)
            return fixture
        import base64
        capture=Path(os.environ.get("SDM_FIXTURE","work/validation-fixture.json"))
        if not capture.is_file() or not capture.stat().st_size:
            raise SystemExit("Set SDM_FIXTURE to a fresh capture from scripts/capture-validation.py")
        names,data=json.loads(capture.read_text())
        rows={tuple(k):base64.b64decode(v) for k,(t,v) in zip(names,data['YT'])}
        # Check the validity window of the signed RRset under test first.
        # An expired recording is not a failure of the product under test.
        sample_type=48 if "--plain-groups" in sys.argv else 1
        def check_window(name,kind):
            sample=rows[(name,kind)]
            _,pos=question_name(sample)
            for _ in range(struct.unpack_from("!H",sample,6)[0]):
                while sample[pos] and sample[pos]<64:
                    pos+=1+sample[pos]
                pos+=2 if sample[pos]&192==192 else 1
                rtype,_,_,rdlen=struct.unpack_from("!HHIH",sample,pos)
                pos+=10
                if rtype==46 and struct.unpack_from("!H",sample,pos)[0]==kind:
                    expires,starts=struct.unpack_from("!II",sample,pos+8)
                    if not starts<=time.time()<expires:
                        raise SystemExit(f"Expired or premature DNSSEC fixture {capture} ({name}, type {kind}). Refresh SDM_FIXTURE with scripts/capture-validation.py")
                    break
                pos+=rdlen
        check_window("cloudflare.com",sample_type)
        good,bad=server("good"),server("bad")
        stripped=server("stripped")
        def strip(q):
            n,e=question_name(q)
            if n=="cloudflare.com" and struct.unpack_from("!H",q,e-4)[0]==1:
                return q[:2]+struct.pack("!5H",0x81a0,1,1,0,0)+q[12:e]+record(b"\xc0\x0c",1,socket.inet_aton("192.0.2.1"))
            return respond(q)
        stripped.answer=strip
        def respond(q,tamper=False):
            name,end=question_name(q)
            k=(name or '.',struct.unpack_from('!H',q,end-4)[0])
            a=rows.get(k)
            if not a:
                return q[:2]+b'\x81\x82'+q[4:6]+bytes(6)+q[12:end]
            packet=bytearray(q[:2]+a[2:])
            packet[3]|=32  # untrusted AD even on unsigned and malformed replies
            if tamper and k==('cloudflare.com',sample_type):
                packet[end+12]^=1
            if k[1] in (43,48):
                time.sleep(.05 if "--profile-churn" in sys.argv else .01)
            return bytes(packet)
        good.answer=respond
        bad.answer=lambda q:respond(q,True)
        def ask(name,expected,flags=288,kind=1,do=False,ident=73):
            q=struct.pack("!6H",ident,flags,1,0,0,int(do))+wire_name(name)+struct.pack("!HH",kind,1)
            if do:
                q+=bytes.fromhex("00002904d0000080000000")
            with socket.socket(type=socket.SOCK_DGRAM) as sock:
                sock.settimeout(5)
                before=time.monotonic()
                sock.sendto(q,('127.0.0.1',port))
                reply=sock.recv(65535)
                ms=(time.monotonic()-before)*1000
                if ident!=73:
                    assert reply[:2]==q[:2] and question_name(reply)[0]==name, (name,reply)
                if expected is not None:
                    assert reply[3]&47==expected,(name,reply.hex()[:160],ms)
                if do:
                    assert b'\x00\x2e\x00\x01' in reply
                return ms
        if "--authority" in sys.argv:
            def no_authority(q):
                name,end=question_name(q)
                if name!="cloudflare.com": return respond(q)
                return (q[:2]+struct.pack("!5H",0x8182,1,0,0,1)+q[12:end]+
                        bytes.fromhex("00002904d0000000000006000f00020016"))
            second=server("second")
            bad.answer=no_authority
            for named in (False,True):
                for validated in (False,True):
                    for confirmed in (False,True):
                        second.answer=no_authority if confirmed else respond
                        mode="" if validated else "dnssec-off "
                        rules=(f"# smartdns-profile test ordered {mode}1 {bad.url} {second.url} {good.url}\n"
                               "# smartdns-group-profile named test\n# smartdns-group cloudflare.com named\n")
                        with core(binary,root,cert,[good.url] if named else [bad.url],
                                  [] if named else [second.url,good.url],rules if named else "",dnssec=validated) as port:
                            ask("cloudflare.com",2 if confirmed else 32 if validated else 0)
                            state=control(root,"/runtime?limit=1")
                            steps=state["rows"][0]["attempts"]
                            assert len(steps)==2 and steps[0]["upstream_ede"]==22,steps
                            assert not state["network_incidents"] and not state["refusal_hits"]
                            if confirmed:
                                row=state["recent_errors"][0]
                                assert row["trace"].count("EDE 22")==2 and row["upstream_ede"]==22,row
            print("Single EDE 22 recovery and two-endpoint stop, normal and named, DNSSEC on/off OK")
            return
        if "--proof-rank" in sys.argv:
            other=server("bad")
            other.answer=bad.answer
            warm="nosuch-validation-78261.cloudflare.com"
            rules=(f"# smartdns-profile auth ordered 1 {good.url}\n"
                   f"# smartdns-group-profile warm auth\n# smartdns-group {warm} warm\n")
            for named in (False,True):
                plan=(f"# smartdns-profile test ordered 1 {bad.url} {other.url} {good.url}\n"
                      "# smartdns-group-profile named test\n# smartdns-group cloudflare.com named\n")
                with core(binary,root,cert,[other.url] if named else [bad.url],[] if named else [other.url,good.url],rules+(plan if named else "")) as port:
                    ask(warm,32)
                    state=control(root,"/runtime?limit=1")
                    assert any(v["server"]==good.url and v["secure"] for v in state["dnssec_servers"]),state["dnssec_servers"]
                    ask("cloudflare.com",32)
                    state=control(root,"/runtime?limit=1")
                    assert any(v["server"]==bad.url and v["bogus"] for v in state["dnssec_servers"]),state["dnssec_servers"]
                    assert not any(v["server"]==other.url and v["bogus"] for v in state["dnssec_servers"]),state["dnssec_servers"]
            print("Validated retry selected in main and named profiles")
            return
        if "--refusal-cache" in sys.argv:
            other=server("bad")
            other.answer=bad.answer
            for named in (False,True):
                rules=(f"# smartdns-profile test ordered 1 {bad.url} {other.url}\n"
                       "# smartdns-group-profile named test\n# smartdns-group cloudflare.com named\n")
                with core(binary,root,cert,[good.url] if named else [bad.url],
                          [] if named else [other.url],rules if named else "") as port:
                    ask("cloudflare.com",2)
                    ask("cloudflare.com",2,ident=190)
                    state=control(root,"/runtime?limit=1")
                    assert state["refusal_hits"]==1,(state["local_dnssec"],state["recent_errors"])
                    assert state["recent_errors"][0]["reason"]=="DNSSEC (cache)"
                    ask("cloudflare.com",32,flags=272)  # CD passes through the fixture response
                    assert control(root,"/cache","POST")["ok"]
                    ask("cloudflare.com",2)
                    assert control(root,"/runtime?limit=1")["refusal_hits"]==1
                    time.sleep(5.1)
                    ask("cloudflare.com",2)
                    assert control(root,"/runtime?limit=1")["refusal_hits"]==1
            with core(binary,root,cert,[bad.url]) as port:
                for _ in range(2): ask("cloudflare.com",2)
                assert not control(root,"/runtime?limit=1")["refusal_hits"]
            print("Confirmed rejection only, CD, flush and expiry OK")
            return
        if "--plain-groups" in sys.argv:
            hits=collections.Counter()
            class UDP(socketserver.BaseRequestHandler):
                def handle(self):
                    q,sock=self.request
                    hits["udp"]+=1
                    reply=answer(q)
                    if truncate:
                        _,end=question_name(q)
                        reply=q[:2]+bytes.fromhex("83800001000000000000")+q[12:end]
                    sock.sendto(reply,self.client_address)
            class TCP(socketserver.StreamRequestHandler):
                def handle(self):
                    n=self.rfile.read(2)
                    if not n: return
                    hits["tcp"]+=1
                    reply=answer(self.rfile.read(int.from_bytes(n,"big")))
                    self.wfile.write(len(reply).to_bytes(2,"big")+reply)
            class V6(socketserver.ThreadingTCPServer):
                address_family=socket.AF_INET6
            tcp=stack.enter_context(socketserver.ThreadingTCPServer(("8.8.8.8",0),TCP))
            udp=stack.enter_context(socketserver.ThreadingUDPServer(tcp.server_address,UDP))
            v6=stack.enter_context(V6(("2001:4860:4860::8888",0),TCP))
            for srv in (udp,tcp,v6):
                threading.Thread(target=srv.serve_forever,daemon=True).start()
                stack.callback(srv.shutdown)
            addr=f"8.8.8.8:{tcp.server_address[1]}"
            addr6=f"tcp://[2001:4860:4860::8888]:{v6.server_address[1]}"
            group="# smartdns-group cloudflare.com named\n"
            for endpoint,truncate in [(addr,False),("udp://"+addr,True),("tcp://"+addr,False),(addr6,False)]:
                answer=respond
                rules=f"# smartdns-group-dns named {endpoint}\n"+group
                with core(binary,root,cert,[bad.url],rules=rules,dnssec=False) as port:
                    hits.clear()
                    ask("cloudflare.com",0,ident=301)
                    ask("cloudflare.com",0,ident=302)
                    assert hits["udp"]==int(not endpoint.startswith("tcp:")),hits
                    assert hits["tcp"]==int(truncate or endpoint.startswith("tcp:")),hits
                    assert control(root,"/runtime?summary=1")["paths"]["cache"]
                    print(endpoint,"TC",truncate,dict(hits),"cache OK",flush=True)
            # A failed group must never reach the working global resolver.
            with socket.socket() as blocked:
                blocked.bind(("8.8.8.8",0))
                down=f"tcp://8.8.8.8:{blocked.getsockname()[1]}"
                for reserve in (""," udp://"+addr):
                    rules=(f"# smartdns-profile test ordered dnssec-off 1 {down}{reserve}\n"
                           "# smartdns-group-profile named test\n"+group)
                    with core(binary,root,cert,[good.url],rules=rules,dnssec=False) as port:
                        hits.clear()
                        ask("cloudflare.com",0 if reserve else 2)
                        assert hits["udp"]==bool(reserve),hits
                        runtime=control(root,"/runtime?summary=1")
                        assert not runtime["paths"].get("upstream"),runtime["paths"]
                        assert all(not s["tls_verified"] for s in runtime["upstreams"] if s["pool"]=="group")
                print("Group isolation and UDP reserve OK",flush=True)
            for endpoint in ("udp://"+addr,"tcp://"+addr):
                for mode,broken,expected in [("",False,32),("",True,2),("dnssec-server ",False,32),("dnssec-off ",True,0)]:
                    answer=bad.answer if broken else respond
                    rules=(f"# smartdns-profile test ordered {mode}1 {endpoint}\n"
                           "# smartdns-group-profile named test\n"+group)
                    with core(binary,root,cert,[good.url],rules=rules,dnssec=False) as port:
                        hits.clear()
                        ask("cloudflare.com",expected,kind=sample_type)
                        assert hits[endpoint[:3]],hits
                        state=control(root,"/runtime?summary=1")
                        if not mode and broken: assert state["local_dnssec"]["bogus"]
                        if expected!=2:
                            ask("cloudflare.com",expected,kind=sample_type)
                            assert state["paths"]["cache"]<control(root,"/runtime?summary=1")["paths"]["cache"]
                        print(endpoint,mode or "local","tampered",broken,"OK",flush=True)
            return
        if "--dnssec-switch" in sys.argv:
            with core(binary,root,cert,[bad.url],dnssec=False) as port:
                ask("cloudflare.com",0)
                ask("cloudflare.com",0)
                state=control(root,"/runtime?summary=1")
                assert state["paths"]["cache"] and not state["local_dnssec"]["warm"],state
                assert not state["local_dnssec"]["keys"]
            for named in [False,True]:
                delegated=(f"# smartdns-profile test ordered dnssec-server 1 {good.url}\n"
                           "# smartdns-group-profile named test\n# smartdns-group cloudflare.com named\n")
                with core(binary,root,cert,[good.url],rules=delegated if named else "",
                          dnssec=False if named else "server") as port:
                    ask("cloudflare.com",32)
                    ask("cloudflare.com",32)
                    ask("cloudflare.com",0,flags=256)
                    ask("cloudflare.com",32,flags=256,do=True)
                    ask("cloudflare.com",0,flags=272)
                    state=control(root,"/runtime?summary=1")
                    assert not state["local_dnssec"]["keys"] and not state["local_dnssec"]["warm"]
                    assert any(a.get("validation")=="server_ad" for r in control(root,"/journal")
                               for a in r.get("attempts",[]))
            def rules(off):
                mode="dnssec-off " if off else ""
                return (f"# smartdns-profile test ordered {mode}1 {bad.url}\n"
                        "# smartdns-group-profile named test\n# smartdns-group cloudflare.com named\n")
            with core(binary,root,cert,[good.url],rules=rules(True)) as port:
                ask("cloudflare.com",0)
                ask("cloudflare.com",0)
                assert control(root,"/runtime?summary=1")["paths"]["cache"]
                ask("google.ch",0)
                assert control(root,"/runtime?summary=1")["local_dnssec"]["insecure"]
                (root/"hosts").write_text(rules(False))
                assert control(root,"/reload","POST")["requested"]
                for _ in range(120):
                    if control(root,"/runtime?summary=1")["cache_entries"]==0: break
                    time.sleep(.025)
                ask("cloudflare.com",2)
                assert control(root,"/runtime?summary=1")["local_dnssec"]["bogus"]
            with core(binary,root,cert,[bad.url],rules=rules(False),dnssec=False) as port:
                ask("cloudflare.com",2)
                ask("google.ch",0)
            print("Per-profile DNSSEC defaults, AD, cache and reload OK")
            return
        if "--truncated-proof" in sys.argv:
            primary,peer=server("truncated"),server("proof")
            seen=[]
            def partial(q):
                name,end=question_name(q)
                kind=struct.unpack_from("!H",q,end-4)[0]
                if (name,kind) in [("",48),("com",43)]:
                    return q[:2]+struct.pack("!5H",0x83b0,1,0,0,0)+q[12:end]
                return respond(q)
            def proof(q):
                name,end=question_name(q)
                seen.append((name,struct.unpack_from("!H",q,end-4)[0]))
                return respond(q)
            primary.answer=partial
            peer.answer=proof
            with core(binary,root,cert,[primary.url],[peer.url]) as port:
                ask("cloudflare.com",32)
                ask("google.ch",0)
                assert ("",48) in seen and ("com",43) in seen,seen
                assert not any(n in ("cloudflare.com","google.ch") and k==1 for n,k in seen),seen
                assert all(row["attempts"][0]["server"]==primary.url for row in control(root,"/journal"))
            with core(binary,root,cert,[primary.url]) as port:
                ask("cloudflare.com",2)
                assert control(root,"/journal")[0]["attempts"][0]["validation"]=="missing"
                assert control(root,"/runtime?summary=1")["local_dnssec"]["truncated_proofs"]
                primary.answer=respond
                ask("cloudflare.com",32)
            # A temporary DS/DNSKEY SERVFAIL must not poison the next validation.
            failed = set()
            def transient(q):
                name,end=question_name(q)
                if name=="cloudflare.com" and struct.unpack_from("!H",q,end-4)[0]==failed_kind and not failed:
                    failed.add(name)
                    return q[:2]+struct.pack("!5H",0x8182,1,0,0,0)+q[12:end]
                return respond(q)
            primary.answer=transient
            for failed_kind in (43,48):
                failed.clear()
                with core(binary,root,cert,[primary.url]) as port:
                    ask("cloudflare.com",2)
                    attempt=control(root,"/journal")[0]["attempts"][0]
                    assert failed and attempt["validation"]=="missing",attempt
                    label="DS" if failed_kind==43 else "DNSKEY"
                    assert attempt["validation_reason"]==f"{label} cloudflare.com SERVFAIL",attempt
                    ask("cloudflare.com",32,kind=28)
                    assert control(root,"/journal")[0]["attempts"][0]["validation"]=="secure"
            print("Truncated DNSKEY/DS, profile fallback and recovery OK")
            return
        if "--profiles" in sys.argv:
            # Cold clients must receive signed answers without any client retry.
            for named in (False,True):
                rules=(f"# smartdns-profile test ordered 1 {bad.url} {good.url}\n"
                       "# smartdns-group-profile named test\n# smartdns-group cloudflare.com named\n") if named else ""
                with core(binary,root,cert,[bad.url],[] if named else [good.url],rules=rules) as port:
                    gate=threading.Barrier(16)
                    def cold(i):
                        gate.wait(timeout=5)
                        return ask("cloudflare.com",32,ident=200+i)
                    with concurrent.futures.ThreadPoolExecutor(16) as pool:
                        times=list(pool.map(cold,range(16)))
                    summary=control(root,"/runtime?summary=1")
                    assert not summary["errors"] and summary["local_dnssec"]["fallback"],summary["error_counts"]
                    assert summary["total"]==16,summary["total"]
                    print("Named" if named else "Default","16/16 cold signed replies, maximum ms",max(times))
            if "--cold" in sys.argv:
                return
        if "--public-keys" in sys.argv:
            with core(binary,root,cert,[bad.url],[good.url]) as port:
                ask("com",32,kind=48,do=True)
                ask("com",32,kind=43,do=True)
                ask("cloudflare.com",32)
                stats=control(root,"/runtime?summary=1")["local_dnssec"]
                log=control(root,"/journal")
                row=next(x for x in log if x["domain"]=="cloudflare.com")
                print("key material",stats,flush=True)
                assert [a["validation"] for a in row["attempts"]]==["bogus","secure"]
                assert stats["proof_saved"] and stats["proof_hits"]
            return
        if "--parallel-replies" in sys.argv:
            # One cold burst. A zero TTL prevents the answer cache masking duplicate I/O.
            local=server("slow","127.0.0.1")
            def slow(q):
                name,end=question_name(q)
                time.sleep(.09)
                if name=="cloudflare.com":
                    return respond(q,True)
                if name=="failed.test":
                    return q[:2]+b"\x81\x82"+q[4:6]+bytes(6)+q[12:end]
                rr=b"\xc0\x0c"+struct.pack("!HHIH",1,1,0,4)+socket.inet_aton("192.0.2.1")
                return q[:2]+struct.pack("!5H",0x8180,1,1,0,0)+q[12:end]+rr
            local.answer=slow
            bad.answer=lambda q:slow(q) if question_name(q)[0]=="cloudflare.com" else respond(q)
            width=16
            mixed=["".join(c.upper() if i&(1<<k) else c for k,c in enumerate("cold"))+".test" for i in range(width)]
            cases=[(mixed,local.url,0),(["cloudflare.com"]*width,bad.url,2),
                   (["failed.test"]*width,local.url,2)]
            for names,url,code in cases:
                for logging in ((True,False) if code else (True,)):
                    with core(binary,root,cert,[url],logging=logging) as port, concurrent.futures.ThreadPoolExecutor(width) as pool:
                        gate=threading.Barrier(width)
                        def client(i):
                            gate.wait(timeout=5)
                            return ask(names[i],code,ident=100+i)
                        ms=sorted(pool.map(client,range(width)))
                        summary=control(root,"/runtime?summary=1")
                        counts=(summary["dnssec_refusals"],summary["errors"])
                        if "--baseline" not in sys.argv:
                            assert counts==((width,0) if url==bad.url else (0,width if code else 0)),counts
                        if not logging:
                            continue
                        log_rows=control(root,"/journal")
                        attempts=sum(len(r.get("attempts",[])) for r in log_rows)
                        print(names[0],attempts,"attempts, mean/max ms",round(statistics.mean(ms),1),round(max(ms),1),counts)
                        assert len(log_rows)==width
                        if "--baseline" not in sys.argv:
                            assert attempts==1
                            assert all(bool(r.get("local_refusal"))==(url==bad.url) for r in log_rows)
            return
        if "--memory-load" in sys.argv:
            capacity=int(os.environ.get("SDM_LOG_ROWS",1024))
            local=server("load","127.0.0.1")
            def answer_local(q):
                _,end=question_name(q)
                return q[:2]+struct.pack("!5H",0x8180,1,1,0,0)+q[12:end]+record(b"\xc0\x0c",1,socket.inet_aton("192.0.2.1"))
            local.answer=answer_local
            idle=[server("idle") for _ in range(9)]
            for s in idle:
                s.answer=answer_local
            with core(binary,root,cert,[local.url],[s.url for s in idle]) as port:
                with concurrent.futures.ThreadPoolExecutor(4) as pool:
                    for case in ("node","NoDe","node"):
                        before=control(root,"/runtime?summary=1")["ready_cache"]
                        times=sorted(pool.map(lambda i:ask(f"{case}{i%1024}.example.org",0),range(capacity)))
                        stats=control(root,"/runtime?summary=1")
                        print(case,stats["rss_kib"],stats["dns_resources"]["anonymous_kib"],
                              stats["ready_cache"]-before,stats["cache_entries"],stats["errors"],
                              round(times[capacity//2],3),round(times[int(capacity*.95)],3))
                        assert not stats["errors"] and stats["retained"]==capacity
                        if case=="NoDe" and "--baseline" not in sys.argv:
                            assert stats["ready_cache"]-before>=capacity*0.95
                    assert len(control(root,"/journal"))==capacity
            return
        if "--ptr-proof" in sys.argv:
            def reverse(q):
                n,e=question_name(q)
                kind=struct.unpack_from("!H",q,e-4)[0]
                if n=="1.google.ch" and kind==12:
                    return q[:2]+struct.pack("!5H",0x8180,1,1,0,0)+q[12:e]+record(b"\xc0\x0c",12,wire_name("host.example"))
                if n=="google.ch" and kind==43:
                    time.sleep(.95)
                return respond(q)
            good.answer=reverse
            silent=server("silent")
            silent.answer=lambda q:None
            second=server("silent")
            second.answer=silent.answer
            with core(binary,root,cert,[good.url],[silent.url,second.url]) as port:
                elapsed=ask("1.google.ch",None,kind=12)
                row=control(root,"/journal")[0]
                print("PTR",round(elapsed),row["rcode"],[(a.get("validation"),a.get("milliseconds")) for a in row["attempts"]])
                if "--baseline" not in sys.argv:
                    assert row["rcode"]=="NOERROR" and len(row["attempts"])==1
                    attempt=row["attempts"][0]
                    assert attempt["validation"]=="insecure"
                    assert attempt["proof_ms"]>=900 and attempt["initial_ms"]<attempt["milliseconds"]
                    assert elapsed<3000
            return
        if not any(flag in sys.argv for flag in ("--baseline","--slow-reserves","--profile-churn","--validator-load","--validator-pressure","--validation-tuning")):
            local=server("watchdog","127.0.0.1")
            def watchdog_answer(q):
                name,end=question_name(q)
                assert b"SDMW" not in q
                if name.lower()=="www.iana.org":
                    return q[:2]+struct.pack("!5H",0x8180,1,1,0,0)+q[12:end]+record(b"\xc0\x0c",1,socket.inet_aton("192.0.2.1"))
                return respond(q)
            local.answer=watchdog_answer
            def tcp_probe(name,tag):
                q=struct.pack("!6H",73,256,1,0,0,int(tag))+wire_name(name)+struct.pack("!HH",1,1)
                if tag:
                    q+=bytes.fromhex("00002904d0000000000008fde9000453444d57")
                with socket.create_connection(("127.0.0.1",port),timeout=4) as sock, sock.makefile("rb") as stream:
                    sock.sendall(len(q).to_bytes(2,"big")+q)
                    return stream.read(int.from_bytes(stream.read(2),"big"))[3]&15
            for logging in (True,False):
                with core(binary,root,cert,[local.url],rules="127.0.0.1 probe.snapshot.smartdns.example.com\n",logging=logging) as port:
                    assert tcp_probe("probe.snapshot.smartdns.example.com",True)==0
                    assert tcp_probe("WwW.IaNa.org",True)==0
                    assert tcp_probe("WwW.IaNa.org",True)==0
                    assert tcp_probe("example.com",True)==2
                    assert tcp_probe("example.com",False)==2
                    stats=control(root,"/runtime?summary=1")
                    counts=[stats[k] for k in ("total","errors","watchdog_queries","watchdog_errors")]
                    assert counts==[1,1,4,1],counts
                    log=control(root,"/journal")
                    assert sum(1 for x in log if x.get("watchdog"))==(3 if logging else 0)
            with core(binary,root,cert,[local.url]) as port:
                for name,kind in [("_dns.resolver.arpa",64),("resolver.arpa",1),("sub.resolver.arpa",28)]:
                    ask(name,0,kind=kind)
                log=control(root,"/journal")
                assert len(log)==3 and all(x["path"]=="local_ddr" and not x["answers"] and not x.get("attempts") for x in log)
                ask("notresolver.arpa",2)
            print("Watchdog split and local DDR OK",flush=True)
        # A recursive forwarder can return a whole chain in one response.
        # The validator still has to establish the unsigned delegation.
        def aliases(q):
            name,end=question_name(q)
            kind=struct.unpack_from("!H",q,end-4)[0]
            if not name.endswith(".google.ch") or kind not in (1,28):
                return respond(q)
            prefix,number=name[0],name[1:].split('.')[0]
            chain=[p+number+".google.ch" for p in "abc"]
            start=chain.index(name)
            if "--alias-load" in sys.argv:
                time.sleep(.17)
            good.hits[prefix]+=1
            # Exercise compression in both owner names and targets.
            suffix=struct.pack("!H",0xc000+13+len(prefix+number))
            def compressed(i):
                return wire_name(chain[i].split('.')[0])[:-1]+suffix
            records=[record(compressed(i),5,compressed(i+1)) for i in range(start,2)]
            records.append(record(wire_name(chain[2]),kind,bytes.fromhex("c0000201") if kind==1 else socket.inet_pton(socket.AF_INET6,"2001:db8::1")))
            if name=="a3.google.ch":
                records.pop()  # terminal address absent, must query c3
            if name=="a4.google.ch":
                records.append(record(wire_name("unrelated.google.ch"),kind,bytes(4)))
            if name=="a5.google.ch":
                target=wire_name("cloudflare.com")
                records=[record(compressed(0),5,target),record(target,1,bytes.fromhex("c0000201"))]
            return q[:2]+struct.pack("!5H",0x81a0,1,len(records),0,0)+q[12:end]+b"".join(records)

        good.answer=aliases
        if "--validation-tuning" in sys.argv:
            # Exercise the entire TCP answer frame, then a short answer and
            # another large one after the worker's page reclamation interval.
            local=server("frames","127.0.0.1")
            def frame_answer(q):
                name,end=question_name(q)
                count=1 if name=="small.test" else 3800
                body=b"".join(record(b"\xc0\x0c",1,socket.inet_aton("192.0.%d.%d"%(i//256,i%256)))
                              for i in range(count))
                return q[:2]+struct.pack("!5H",0x8180,1,count,0,0)+q[12:end]+body
            local.answer=frame_answer
            with core(binary,root,cert,[local.url]) as port:
                for name in ("large.test","small.test","again.test"):
                    if name=="again.test":
                        time.sleep(1.5)
                    q=struct.pack("!6H",73,256,1,0,0,0)+wire_name(name)+struct.pack("!HH",1,1)
                    with socket.create_connection(("127.0.0.1",port),timeout=4) as sock, sock.makefile("rb") as stream:
                        sock.sendall(len(q).to_bytes(2,"big")+q)
                        answer=stream.read(int.from_bytes(stream.read(2),"big"))
                        expected=frame_answer(q)
                        assert len(answer)==len(expected) and answer[12:]==expected[12:],(name,len(answer))
                print("TCP frames OK",len(answer))
            # The first response needs several proofs. The next one uses
            # the same resolver under jitter, with nine alternatives.
            def jitter(q):
                name,end=question_name(q)
                if name=="a101.google.ch": time.sleep(.31)
                elif name=="a100.google.ch": time.sleep(.12)
                elif struct.unpack_from("!H",q,end-4)[0] in (43,48): time.sleep(.085)
                return aliases(q)
            good.answer=jitter
            alternatives=[server("other") for _ in range(9)]
            for alt in alternatives: alt.answer=aliases
            with core(binary,root,cert,[good.url],[s.url for s in alternatives]) as port:
                ask("a100.google.ch",0)
                ask("a101.google.ch",0)
                rows=control(root,"/journal")
                print("jitter",[(r["path"],r["milliseconds"],r["attempts"][0]["key_queries"]) for r in rows])
                if "--baseline" not in sys.argv:
                    assert len(rows)==2 and all(r["path"]=="upstream" and
                        r["attempts"][-1]["validation"]=="insecure" for r in rows),rows
            return
        if "--validator-pressure" in sys.argv:
            # More profiles than resident contexts. Every primary is healthy.
            # The reserve must stay unused even if admission takes a whole slice.
            def delayed_primary(q):
                if question_name(q)[0].endswith(".google.ch"):
                    time.sleep(.19)
                return aliases(q)
            good.answer=delayed_primary
            standby=server("unexpected")
            standby.answer=aliases
            rules=""
            for i in range(12):
                rules+=(f"# smartdns-profile test{i} ordered 1 {good.url} {standby.url}\n"
                        f"# smartdns-group-profile group{i} test{i}\n"
                        f"# smartdns-group a{i+100}.google.ch group{i}\n")
            with core(binary,root,cert,[good.url],[standby.url],rules=rules) as port:
                with concurrent.futures.ThreadPoolExecutor(12) as pool:
                    ms=list(pool.map(lambda i:ask(f"a{i}.google.ch",0),range(100,112)))
                log=control(root,"/journal")
                stats=control(root,"/runtime?summary=1")["local_dnssec"]
                print("pressure",stats,"max ms",round(max(ms)))
                assert len(log)==12 and stats["busy"] and max(ms)<3100
                assert all(len(r["attempts"])==1 and r["upstream"]==good.url and
                           r["attempts"][0]["validation"]=="insecure" for r in log)
                assert any(r.get("deferred_ms") and r["attempts"][0]["validation_wait_ms"] for r in log)
            # Pin every resident slot, then make one of those profiles try
            # a different resolver after a bad signature. Only a new proof wins.
            release=threading.Event()
            entered=[threading.Event() for i in range(4)]
            def pinned(q):
                name,end=question_name(q)
                if name.startswith("a") and name.endswith(".google.ch"):
                    entered[int(name[1:4])-100].set()
                    release.wait(1.2)
                return respond(q,True) if name=="cloudflare.com" else aliases(q)
            good.answer=pinned
            with open(binary[-1],"rb") as stream:
                header=stream.read(5)
            assert header[:4]==b"\x7fELF" and header[4] in (1,2)
            pins=3 if header[4]==1 else 4
            with core(binary,root,cert,[good.url],[standby.url],rules=rules+"# smartdns-group cloudflare.com group0\n") as port:
                with concurrent.futures.ThreadPoolExecutor(pins) as pool:
                    tasks=[pool.submit(ask,f"a{i+100}.google.ch",0) for i in range(pins)]
                    try:
                        assert all(e.wait(1) for e in entered[:pins])
                        ask("cloudflare.com",32)
                    finally:
                        release.set()
                    for task in tasks:
                        task.result()
                stats=control(root,"/runtime?summary=1")["local_dnssec"]
                row=next(x for x in control(root,"/journal") if x["domain"]=="cloudflare.com")
                assert [a["validation"] for a in row["attempts"]]==["bogus","secure"],row
                assert stats["transient"]==1 and stats["contexts"]==pins,stats
            return
        if "--validator-load" in sys.argv:
            # Distinct owners below a real, proven unsigned delegation. Never send
            # synthetic names outside the isolated namespace. Two silent primaries.
            def load_answer(q,primary):
                name,end=question_name(q)
                if name.startswith("a") and name.endswith(".google.ch"):
                    i=int(name[1:].split(".")[0])
                    if primary and i in (1043,1117):
                        return None
                    time.sleep((85+(i*37)%85)/1000)
                return aliases(q)
            good.answer=lambda q:load_answer(q,True)
            backups=[server("reserve") for _ in range(9)]
            for s in backups:
                s.answer=lambda q:load_answer(q,False)
            for width in (4,8,16,32):
                with core(binary,root,cert,[good.url],[s.url for s in backups]) as port:
                    with concurrent.futures.ThreadPoolExecutor(width) as pool:
                        start=time.monotonic()
                        ms=sorted(pool.map(lambda i:ask(f"a{i}.google.ch",None,kind=1 if i%2 else 28),range(1000,1160)))
                        seconds=time.monotonic()-start
                    log=control(root,"/journal")
                    assert len(log)==160 and len({r["domain"] for r in log})==160
                    stats=control(root,"/runtime?summary=1")["local_dnssec"]
                    for row in log:
                        if row["path"]=="fallback" and row["domain"] not in ("a1043.google.ch","a1117.google.ch"):
                            print("additional fallback",row["domain"],
                                  [(a.get("validation"),a.get("timeout_ms"),a.get("milliseconds")) for a in row["attempts"]])
                    failures=sum(r["rcode"]!="NOERROR" for r in log)
                    print("width",width,"mean/p50/p95/max",*(round(x,1) for x in
                          (statistics.mean(ms),statistics.median(ms),ms[151],ms[-1])),
                          "qps",round(160/seconds,1),"failed",failures,
                          "reserve",sum(x["path"]=="fallback" for x in log),
                          "queue",round(statistics.mean(x.get("queue_ms",0) for x in log),1),
                          "slot",round(statistics.mean(sum(a.get("validation_wait_ms",0) for a in x.get("attempts",[])) for x in log),1),
                          "busy",stats["busy"],"peak",stats.get("peak"),flush=True)
                    if "--baseline" not in sys.argv:
                        assert not failures and all(r["attempts"][-1]["validation"]=="insecure" for r in log)
                        assert not any(a.get("validation")=="busy" for r in log for a in r["attempts"])
                        assert ms[-1]<3100
            return
        if "--profile-churn" in sys.argv:
            # One hot profile, then enough one-off endpoints to fill every validator.
            # No DNSSEC records may cross profile or endpoint boundaries.
            cold=[server("other") for _ in range(5)]
            rules=""
            for i,s in enumerate(cold):
                s.answer=aliases
                rules+=(f"# smartdns-profile test{i} ordered 1 {s.url}\n"
                        f"# smartdns-group-profile group{i} test{i}\n"
                        f"# smartdns-group a{i+20}.google.ch group{i}\n")
            with core(binary,root,cert,[good.url],rules=rules) as port:
                for i in [10,11,20,21,22,23,24,12]:
                    elapsed=ask(f"a{i}.google.ch",0)
                    entry=control(root,"/journal")[0]
                    check=entry["attempts"][-1]
                    print(i,check["key_queries"],"key queries",round(elapsed,1),"ms",flush=True)
                    assert check["validation"]=="insecure"
                    if i>=20:
                        assert entry["upstream"]==cold[i-20].url
                    elif i!=10 and "--baseline" not in sys.argv:
                        assert not check["key_queries"],entry
            # A single successful reserve is worth keeping while a sequence
            # of unrelated one-shot profiles rotates through the other slots.
            unavailable=server("offline")
            unavailable.answer=lambda q:respond(q)
            with core(binary,root,cert,[unavailable.url],[good.url],rules=rules) as port:
                for i in [31,20,21,22,23,24,32]:
                    ask(f"a{i}.google.ch",0)
                    entry=control(root,"/journal")[0]
                    if i>=31:
                        check=entry["attempts"][-1]
                        assert entry["upstream"]==good.url and check["validation"]=="insecure",entry
                        print("reserve",i,check["key_queries"],"key queries")
                        if i==32 and "--baseline" not in sys.argv:
                            assert not check["key_queries"],entry
            return
        if "--slow-reserves" in sys.argv:
            # One silent primary, nine independently listening DoT reserves.
            def delayed(q):
                name,end=question_name(q)
                if name.startswith("a") and name.endswith(".google.ch"):
                    time.sleep(.38)
                return aliases(q)
            silent=server("silent")
            silent.answer=lambda q:None
            backups=[server("slow") for _ in range(9)]
            for s in backups:
                s.answer=delayed
            urls=[s.url for s in backups]
            for named in (False,True):
                rules=(f"# smartdns-profile test ordered 1 {silent.url} {' '.join(urls)}\n"
                       "# smartdns-group-profile named test\n# smartdns-group *.google.ch named\n") if named else ""
                with core(binary,root,cert,[bad.url] if named else [silent.url],[] if named else urls,rules=rules) as port:
                    width=32 if "--burst" in sys.argv else 4
                    total=max(8,width)
                    with concurrent.futures.ThreadPoolExecutor(width) as pool:
                        times=[]
                        for start in range(10,10+total,width):
                            times.extend(pool.map(lambda i:ask(f"a{i}.google.ch",None,kind=28),range(start,start+width)))
                    log=control(root,"/journal")
                    failures=sum(x["rcode"]=="SERVFAIL" for x in log)
                    if "--detail" in sys.argv:
                        print(collections.Counter((a.get("validation"),a.get("failure"))
                              for x in log for a in x.get("attempts",[])))
                    print("slow", "named" if named else "main","median/p95 ms",
                          round(statistics.median(times)),round(sorted(times)[(95*total-1)//100]), "SERVFAIL",failures,
                          "attempts",sum(len(x.get("attempts",[])) for x in log),
                          "paths",collections.Counter(x["path"] for x in log),flush=True)
                    if "--baseline" not in sys.argv:
                        assert len(log)==total
                        assert all(x["rcode"]=="NOERROR" and x["upstream"] in urls for x in log),failures
                        assert all(x["attempts"][-1].get("validation")=="insecure" for x in log)
                        assert max(times)<3100
                        traces=[row for x in log for a in x.get("attempts",[]) for row in a.get("address_attempts",[])]
                        assert traces and all(row["local_port"] and row["remote_port"] and row["started_unix_ms"] for row in traces)
            for s in backups:
                s.answer=silent.answer
            with core(binary,root,cert,[silent.url],urls) as port:
                elapsed=ask("a19.google.ch",2,kind=28)
                attempts=len(control(root,"/journal")[0]["attempts"])
                print("All silent ms",round(elapsed),"attempts",attempts,flush=True)
                assert elapsed<3100
                if "--baseline" not in sys.argv:
                    assert 2<=attempts<=5
            return
        if "--alias-load" in sys.argv:
            silent=[server("unavailable") for _ in range(9)]
            for s in silent:
                s.answer=lambda q:None
            with core(binary,root,cert,[silent[0].url],[good.url]+[s.url for s in silent[1:]]) as port:
                with concurrent.futures.ThreadPoolExecutor(6) as pool:
                    delays=[]
                    for start in range(0,36,6):
                        delays.extend(pool.map(lambda i:ask(f"a{i+10}.google.ch",None,kind=28),range(start,start+6)))
                journal=control(root,"/journal")
                print("alias load",good.hits,"median/p95/max",*[round(sorted(delays)[i],1) for i in (18,34,35)],
                      "rcodes",collections.Counter(x["rcode"] for x in journal),"paths",collections.Counter(x["path"] for x in journal),
                      "attempts",collections.Counter(a.get("validation") for x in journal for a in x["attempts"]))
            if "--baseline" not in sys.argv:
                assert len(journal)==36 and all(x["rcode"]=="NOERROR" and x["path"]=="fallback" for x in journal)
                assert good.hits=={"a":36}
                assert all(x["attempts"][-1].get("cname_reused")==2 for x in journal)
            return
        with core(binary,root,cert,[good.url]) as port:
            ask("a1.google.ch",0,kind=28)
            ask("a2.google.ch",0)
            assert good.hits=={"a":2},good.hits
            assert all(x["attempts"][0]["cname_reused"]==2 for x in control(root,"/journal"))
            ask("a3.google.ch",0)
            assert good.hits["c"]==1 and not good.hits["b"]
            ask("a4.google.ch",0)
            assert good.hits["b"]==1
            ask("a5.google.ch",2)
            assert control(root,"/journal")[0]["attempts"][0]["cname_reused"]==1
        good.answer=respond
        for alg in (13,14,15):
            check_window(f"ab163e12.test-alg{alg}.dnscheck.tools",1)
        with core(binary,root,cert,[good.url]) as port:
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                tasks=[pool.submit(ask,'ab163e12'+suffix+'.test-alg%d.dnscheck.tools'%alg,code)
                       for alg in (13,14,15) for suffix,code in [('',32),('-badsig',2)]]
                print("cold ms",[round(t.result(),2) for t in tasks])
                ask("google.ch",0)
                ask("cloudflare.com",32)
                ask("cloudflare.com",0,256)
                ask("cloudflare.com",32,256,28,True)
                ask("nosuch-validation-78261.cloudflare.com",32)
                journal=control(root,"/journal")
                assert sum(bool(row.get("local_refusal")) for row in journal)==3
                assert any(a.get("validation")=="secure" for row in journal for a in row.get("attempts",[]))
                ms=sorted(pool.map(lambda i:ask("cloudflare.com",32),range(600)))
                print("cache median/p95 ms",ms[300],ms[570])
            stats=control(root,'/runtime?summary=1')["local_dnssec"]
            print(stats)
            summary=control(root,'/runtime?summary=1')
            assert summary["dnssec_refusals"]==3 and not summary["errors"],summary["error_counts"]
            assert stats["secure"]>=5 and stats["insecure"] and stats["bogus"]>=3
        local_rules=("192.0.2.8 printer.local\n"
                     f"# smartdns-group-dns lab {good.url}\n# smartdns-group routed.home.arpa lab\n")
        with core(binary,root,cert,[good.url],rules=local_rules) as port:
            for name in ("local","pRiNtEr2.LoCaL","_http._tcp.local","home.arpa","nas.home.arpa"):
                ask(name,3,kind=28)
            ask("printer.local",0)
            local_rows=control(root,"/journal")
            assert local_rows[0]["path"]=="hosts"
            assert all(x["path"]=="local_zone" and not x.get("attempts") for x in local_rows[1:])
            assert control(root,"/runtime?summary=1")["paths"]["local_zone"]==5
            for name in ("routed.home.arpa","notlocal","nothome.arpa","local.example.com"):
                ask(name,None)
                row=control(root,"/journal")[0]
                assert row["path"]!="local_zone" and row.get("attempts"),row
        local_failure=server("opaque","127.0.0.1")
        def opaque(q):
            _,end=question_name(q)
            return q[:2]+b"\x81\x82"+q[4:6]+bytes(6)+q[12:end]
        local_failure.answer=opaque
        with core(binary,root,cert,[local_failure.url],[good.url]) as port:
            for domain,expected,verdict in [("google.ch",0,"insecure"),("cloudflare.com",32,"secure"),
                                           ("nosuch-validation-78261.cloudflare.com",32,"secure")]:
                ask(domain,expected)
                row=control(root,"/journal")[0]
                assert row["path"]=="fallback" and row["attempts"][-1]["validation"]==verdict
        with core(binary,root,cert,[stripped.url]) as port:
            ask("cloudflare.com",2)
        for logging in [True,False]:
            with core(binary,root,cert,[bad.url],logging=logging) as port:
                ask("cloudflare.com",2)
                summary=control(root,'/runtime?summary=1')
                assert summary["dnssec_refusals"]==1 and not summary["errors"],summary["error_counts"]
                assert bool(control(root,"/journal"))==logging
                assert summary["servfail"]==1 and not summary["servfail_other"]
                assert summary["dnssec_primary"]==int(logging)
                assert summary["dnssec_unclassified"]==int(not logging)
                assert "dnssec_history" not in summary
                detail=control(root,"/runtime?limit=1")
                assert detail["dnssec_servers"][0]["bogus"]==1
                assert bool(detail["dnssec_history"])==logging
                if logging:
                    example=detail["dnssec_history"][0]["examples"][0]
                    assert example["domain"]=="cloudflare.com" and example["server"]==bad.url
                    reason=detail["rows"][0]["attempts"][0]["validation_reason"]
                    assert reason and reason==example["reason"] and "192.0.2.1" not in reason
                assert sum(b.get("servfail",0) for b in detail["buckets"])==1
        with core(binary,root,cert,[bad.url],[good.url]) as port:
            ask("cloudflare.com",32)
            detail=control(root,"/runtime?limit=1")
            assert detail["local_dnssec"]["fallback"] and not detail["servfail"]
            endpoints={s["server"]:s for s in detail["dnssec_servers"]}
            assert endpoints[bad.url]["bogus"]==1 and endpoints[good.url]["recovered"]==1
            assert detail["rows"][0]["attempts"][-1]["validation_recovered"]
        rules=(f"# smartdns-profile test ordered 1 {bad.url} {good.url}\n"
               "# smartdns-group-profile named test\n# smartdns-group cloudflare.com named\n")
        with core(binary,root,cert,[bad.url],rules=rules) as port:
            ask("cloudflare.com",32)
            detail=control(root,"/runtime?limit=1")
            assert detail["local_dnssec"]["fallback"] and not detail["servfail"]
            endpoints={s["server"]:s for s in detail["dnssec_servers"]}
            assert endpoints[bad.url]["bogus"]==1 and endpoints[good.url]["recovered"]==1
            assert detail["rows"][0]["attempts"][-1]["validation_recovered"]
        manual=f"# smartdns-group-dns custom {stripped.url}\n# smartdns-group cloudflare.com custom\n"
        with core(binary,root,cert,[bad.url],rules=manual) as port:
            ask("cloudflare.com",32)
            assert not control(root,"/runtime?summary=1")["local_dnssec"]["secure"]
        # A cold chain needs several exchanges. With ten endpoints the
        # first responder must not lose its proof halfway through.
        def slow_keys(q):
            _,end=question_name(q)
            if struct.unpack_from("!H",q,end-4)[0] in (43,48):
                time.sleep(.095)
            return respond(q)
        good.answer=slow_keys
        reserves=[server("unavailable") for _ in range(9)]
        for reserve in reserves:
            reserve.answer=lambda q: None
        # Missing fixture yields SERVFAIL, never a signature rejection.
        with core(binary,root,cert,[bad.url]) as port:
            ask("unavailable.example",2)
            summary=control(root,"/runtime?summary=1")
            assert summary["errors"]==1 and not summary["dnssec_refusals"]
        # A failed cross-check must not erase a verified refusal or fan out.
        second=server('bad')
        second.answer=bad.answer
        for backup in (second, reserves[0]):
            with core(binary,root,cert,[bad.url],[backup.url]+[s.url for s in reserves[1:]]) as port:
                ask("cloudflare.com",2)
                summary=control(root,"/runtime?summary=1")
                assert summary["dnssec_refusals"]==1 and not summary["errors"],summary["error_counts"]
                assert not summary["network_incidents"]
                assert len(control(root,"/journal")[0]["attempts"])==2
        with core(binary,root,cert,[good.url],[s.url for s in reserves]) as port:
            delay=ask("ab163e12.test-alg13.dnscheck.tools",32)
            assert delay<3000,delay
            print("Ten endpoints, cold DNSSEC chain ms",delay)
        local=server("local","127.0.0.1")
        local.answer=strip
        with core(binary,root,cert,[local.url]) as port:
            # Even a client requesting AD must not get a local exception's
            # unverified assertion. Its address remains usable with AD clear.
            ask("cloudflare.com",0)
            ask("cloudflare.com",0,256)
            assert all(row["answers"]==["192.0.2.1"] for row in control(root,"/journal"))
            assert not control(root,'/runtime?summary=1')["local_dnssec"]["secure"]
        print("DNSSEC local validation, forged AD, unsigned, denial and both fallback paths passed")
main()
