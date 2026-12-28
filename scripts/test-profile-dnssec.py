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

    def answer(self, q):
        name, end = question_name(q)
        self.hits[name] += 1
        kind = struct.unpack_from("!H", q, end - 4)[0]
        flags, answers, authority, additional = 0x8180, [], [], []
        is_probe = name.endswith(".dnscheck.tools")
        mode = (self.probe_mode or self.mode) if is_probe else self.mode
        if mode == "bad" and name.startswith("alias."):
            return (q[:2] + struct.pack("!5H", flags, 1, 1, 0, 0) + q[12:end]
                    + record(b"\xc0\x0c", 5, wire_name("signed.test")))
        if mode == "bad" and name.startswith("signed"):
            flags |= 0x20
        if is_probe and mode == "bad-second":
            mode = "bad" if ".test-alg14." in name else "good"
        if is_probe and mode == "mixed":
            if ".test-alg14." in name:
                self.second_started.set()
                assert self.release_second.wait(5)
                mode = "silent" if self.drop_second else "good"
            else:
                mode = "bad" if ".test-alg13." in name else "good"
        if is_probe and self.probe_delay:
            time.sleep(self.probe_delay)
        bogus = "badsig" in name or name.startswith("bogus")
        if is_probe and bogus and self.bad_delay:
            time.sleep(self.bad_delay)
        if mode == "silent" or name == "timeout.test":
            return None
        if name.startswith("norecurse-") and not q[2] & 1:
            flags = 0x8085
        elif name.startswith("ede-"):
            flags |= 2
            codes = name.split(".")[0].split("-")[1:]
            options = b"".join(struct.pack("!HHH", 15, 2, int(code)) for code in codes)
            additional = [b"\0" + struct.pack("!HHIH", 41, 1232, 0, len(options)) + options]
        elif (mode == "opaque" and name.endswith("-opaque.test")) or name == "opaque.test":
            flags |= 2
        elif mode in ("good", "no-ad") and bogus and not q[3] & 16:
            flags |= 2
            additional = [b"\0" + struct.pack("!HHIHHHH", 41, 1232, 0, 6, 15, 2, 6)]
        elif mode == "policy" and is_probe and bogus:
            flags |= 2
            additional = [b"\0" + struct.pack("!HHIHHHH", 41, 1232, 0, 6, 15, 2, 15)]
        elif is_probe and mode == "unknown":
            flags |= 5
        elif kind == 43:
            self.ds[name] += 1
            if mode in ("good", "unknown") and name.startswith("unsigned"):
                flags |= 0x20
                # AD-signed exact delegation: NS present, DS and SOA absent.
                authority = [record(b"\xc0\x0c", 47, wire_name("next.test") + b"\0\x01\x20")]
                if name == "unsigned.short":
                    authority[0] = authority[0][:6] + struct.pack("!I",2) + authority[0][10:]
        else:
            if (mode == "good" and (is_probe or name.startswith("signed"))) or (mode == "policy" and is_probe):
                flags |= 0x20
            address = "192.0.2.2" if mode == "good" else "192.0.2.1"
            answers = [record(b"\xc0\x0c", 1, socket.inet_aton(address))]
        flags |= q[3] & 16
        return (q[:2] + struct.pack("!5H", flags, 1, len(answers), len(authority), len(additional))
                + q[12:end] + b"".join(answers + authority + additional))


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
def core(command, root, cert, primary, reserves=(), rules=""):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    hosts = root / "hosts"
    hosts.write_text("127.0.0.1 marker.test\n" + rules)
    conf = root / "dns.conf"
    conf.write_text(f"listen 127.0.0.1:{port}\nhosts {hosts}\nca_file {cert}\n"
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
            yield port
        except BaseException:
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise
        finally:
            child.terminate()
            child.wait(timeout=10)


def request(port, name, code=0, ip=None, ad=False, cd=False):
    flags = 0x100 | (0x20 if ad else 0) | (0x10 if cd else 0)
    q = struct.pack("!6H", 123, flags, 1, 0, 0, 0) + wire_name(name) + struct.pack("!HH", 1, 1)
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.sendto(q, ("127.0.0.1", port))
        reply = sock.recv(65535)
    assert reply[3] & 15 == code, (name, code, reply.hex())
    assert struct.unpack_from("!H", reply, 6)[0] == bool(ip), (name, reply.hex())
    if ip:
        assert reply.endswith(socket.inet_aton(ip)), (name, ip, reply.hex())
    if name.startswith("signed") and ip and ip=="192.0.2.1":
        assert not reply[3]&32, reply.hex()
    elif name.startswith("signed") and ip:
        assert bool(reply[3] & 0x20) == ad, (name, "AD", reply.hex())

def control(root, path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        sock.connect(str(root / "dns.conf.sock"))
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
        with sock.makefile("rb") as stream:
            response = stream.read()
    return json.loads(response.split(b"\r\n\r\n", 1)[1])


def wait_status(root, url, expected, timeout=40):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        for row in control(root, "/runtime?summary=1")["upstreams"]:
            if row["server"] == url and row.get("dnssec","unknown") == expected:
                return
        time.sleep(.1)
    raise AssertionError((url, expected, "background verdict missing"))


def cold_start(binary, root, cert, good):
    # A forwarding client retries a failed lookup, sending RD=0 between
    # retries. The only configured upstream needs six DNSSEC checks.
    before = os.times()
    good.probe_delay = .035
    def client(i):
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.settimeout(4)
            for attempt in range(32):
                for rd in (True, False):
                    name = ("cold-" if rd else "norecurse-") + str(i) + ".test"
                    q = struct.pack("!6H", i, 256 if rd else 0, 1, 0, 0, 0) + wire_name(name) + struct.pack("!HH", 1, 1)
                    sock.sendto(q, ("127.0.0.1", port))
                    a = sock.recv(65535)
                    if rd and a[3] & 15 == 0:
                        assert a.endswith(socket.inet_aton("192.0.2.2"))
                        return attempt
                    assert a[3] & 15 == (2 if rd else 5), (name, a.hex())
            return 32
    try:
        with concurrent.futures.ThreadPoolExecutor(16) as pool, core(binary, root, cert, [good.url]) as port:
            start = time.monotonic()
            retries = list(pool.map(client, range(16)))
            stats = control(root, "/runtime?summary=1")
            print("Cold start: 16 clients, retries", sum(retries), "elapsed", round(time.monotonic()-start,3),
                  "RD=0", stats["rd0_replies"], flush=True)
            assert not any(retries), retries
            wait_status(root, good.url, "validating", 2)
            request(port, "bogus-cold.test", 2)
    finally:
        good.probe_delay = 0
        after = os.times()
        cpu = after.children_user + after.children_system - before.children_user - before.children_system
        print("Cold start child CPU seconds:", round(cpu, 3), flush=True)


def cycles(binary, root, cert, primary, reserve, baseline):
    # Real five-minute leases, regular 30-second probes and unique unsigned
    # names. Only the capability exchanges on the primary become inconclusive.
    primary.probe_delay = reserve.probe_delay = .08
    with core(binary, root, cert, [primary.url], [reserve.url]) as port:
        wait_status(root, primary.url, "validating")
        wait_status(root, reserve.url, "validating")
        start = time.monotonic()
        samples, failures, served, statuses = [], 0, collections.Counter(), []
        def one(index):
            began = time.monotonic()
            try:
                request(port, f"load-{index}.test", ip="192.0.2.2")
                ok = True
            except (OSError, AssertionError):
                ok = False
            return round((time.monotonic()-began)*1000, 2), ok

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as clients:
            while time.monotonic()-start < 510:
                elapsed = time.monotonic()-start
                # Withhold the first renewal through expiry, then publish an
                # explicit bad verdict. The reserve keeps validating throughout.
                primary.probe_mode = "unknown" if 60 < elapsed < 345 else "bad" if 345 <= elapsed < 425 else None
                runtime = control(root, "/runtime?summary=1")["upstreams"]
                pair = tuple(row["dnssec"] for row in runtime[:2])
                if not statuses or statuses[-1][1] != pair:
                    statuses.append((round(elapsed),pair))
                offset = len(samples)
                for ms, ok in clients.map(one, range(offset,offset+12)):
                    samples.append(ms)
                    failures += not ok
                for key, fixture in (("primary",primary), ("reserve",reserve)):
                    served[key] = sum(v for n,v in fixture.hits.items() if n.startswith("load-"))
                if not baseline:
                    request(port,f"bogus-{offset}.test",2)
                time.sleep(2)
        ordered = sorted(samples)
        rounds = sum(v for n,v in reserve.hits.items() if n.endswith("-badsig.test-alg15.dnscheck.tools"))
        print(json.dumps(dict(samples=len(samples), failures=failures, p50=ordered[len(ordered)//2],
                              p95=ordered[len(ordered)*95//100], max=max(ordered),served=served,
                              reserve_checks=rounds,statuses=statuses)),flush=True)
        if not baseline:
            assert not failures and served["reserve"] and rounds>=3
            values = [pair[0] for _,pair in statuses]
            assert values == ["validating", "unknown", "rejected", "validating"], statuses
            expires = next(t for t,pair in statuses if pair[0]=="unknown")
            # Timed from when both servers were ready (~1 s after primary).
            assert 290 <= expires <= 305, statuses
            assert all(pair[1]=="validating" for _,pair in statuses), statuses
            assert served.total()==len(samples), "redundant client attempts"
            assert any(n.startswith("load-") for n in primary.hits)


def adaptive(binary,root,cert,server,baseline):
    # Load through a validated primary while a BI.ZONE-like reserve takes
    # longer than a standard round to reject each bogus signature.
    good,slow=server("good"),server("no-ad")
    slow.bad_delay=3.25
    with core(binary,root,cert,[good.url],[slow.url]) as port:
        wait_status(root,good.url,"validating")
        start=time.monotonic()
        while not any("badsig" in name for name in slow.hits):
            assert time.monotonic()-start<8
            time.sleep(.05)
        samples=[]
        start=time.monotonic()
        def issue(i):
            t=time.monotonic()
            request(port,f"busy-{i}.test",ip="192.0.2.2")
            return (time.monotonic()-t)*1000
        with concurrent.futures.ThreadPoolExecutor(12) as clients:
            for k in range(150):
                samples.extend(clients.map(issue,range(12*k,12*k+12)))
                time.sleep(max(0,start+(k+1)*.1-time.monotonic()))
        stats=control(root,"/runtime?summary=1")
        print("1800 cold queries, 12 clients, p50/p95/p99 ms",*[round(sorted(samples)[i],2) for i in (899,1709,1781)],
              "errors",stats["errors"],"transport timeouts",stats["attempt_timeouts"],flush=True)
        assert not stats["errors"] and not stats["attempt_timeouts"]
        if baseline:
            return
        until=time.monotonic()+10
        while True:
            row=control(root,"/runtime?summary=1")["upstreams"][1]
            assert row["dnssec"]=="unknown" and row["state"]=="up" and not row["timeouts"],row
            if row["dnssec_extended"] and set(row["dnssec_tests"].values())=={"no_ad"}:
                break
            assert time.monotonic()<until,row
            time.sleep(.1)
        assert sum("badsig" in n for n in slow.hits)==4,slow.hits
    limited=server("bad")
    rules=(f"# smartdns-profile test ordered 1 {limited.url} {good.url}\n"
           "# smartdns-group-profile named test\n# smartdns-group *.named.unsigned.test named\n")
    with core(binary,root,cert,[limited.url],[good.url],rules=rules) as port:
        wait_status(root,limited.url,"rejected")
        wait_status(root,good.url,"validating")
        def learn(name,zone):
            time.sleep(.3)
            before=good.ds[zone]
            request(port,name,ip="192.0.2.2")
            until=time.monotonic()+3
            while good.ds[zone]==before:
                assert time.monotonic()<until,(name,good.ds)
                time.sleep(.02)
            time.sleep(.1)
        learn("one.unsigned.test","unsigned.test")
        request(port,"two.unsigned.test",ip="192.0.2.1")
        request(port,"signed-ad.unsigned.test",ip="192.0.2.1",ad=True)
        request(port,"alias.unsigned.test",ip="192.0.2.2")
        request(port,"fakeunsigned.test",ip="192.0.2.2")
        request(port,"bogus-test.test",2)
        assert not limited.hits["fakeunsigned.test"] and not limited.hits["bogus-test.test"]
        learn("one.named.unsigned.test","unsigned.test")
        request(port,"two.named.unsigned.test",ip="192.0.2.1")
        assert good.ds["unsigned.test"]==2 and not limited.ds,good.ds
        learn("a.unsigned.short","unsigned.short")
        request(port,"b.unsigned.short",ip="192.0.2.1")
        time.sleep(2.1)
        request(port,"b.unsigned.short",ip="192.0.2.2")
        assert limited.hits["b.unsigned.short"]==1 and good.hits["b.unsigned.short"]==1
        def mixed(i):
            t=time.monotonic()
            restricted=i%2==0
            name=f"load-{i}.unsigned.test" if restricted else f"signed-{i}.test"
            request(port,name,ip="192.0.2.1" if restricted else "192.0.2.2")
            return (time.monotonic()-t)*1000
        with concurrent.futures.ThreadPoolExecutor(12) as clients:
            samples=sorted(clients.map(mixed,range(600)))
        print("Mixed 600 p50/p95/p99 ms",*[round(samples[i],2) for i in (299,569,593)],flush=True)
        assert not any(n.startswith("signed-") and n.endswith(".test") and "unsigned" not in n for n in limited.hits)
    with core(binary,root,cert,[slow.url]) as port:
        request(port,"unproven.test",2)
        t=time.monotonic()
    assert time.monotonic()-t<2, "slow DNSSEC check blocked shutdown"
    print("No false AD, profile and zone boundaries, cancellation: PASS",flush=True)


def main():
    # The historical suite models upstream AD-capability checks. Since 0.11
    # the local validator needs signed records, including for cold starts.
    if not any(flag in sys.argv for flag in ("--legacy","--baseline","--cycles","--adaptive")):
        script=Path(__file__).with_name("test-local-validation.py")
        subprocess.run([sys.executable, str(script), *sys.argv[1:], "--profiles"],check=True)
        return
    long_test = "--cycles" in sys.argv or "--baseline" in sys.argv
    binary = [arg for arg in sys.argv[2:] if not arg.startswith("--")] + [str(Path(sys.argv[1]).resolve())]
    assert not subprocess.check_output(["ip", "route", "show", "default"]).strip(), "use an isolated network namespace"
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", "8.8.8.8/32", "dev", "lo"], check=True)
    subprocess.run(["ip", "-6", "addr", "add", "2001:4860:4860::8888/128", "dev", "lo", "nodad"], check=True)
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        root = Path(work)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                        "-subj", "/CN=fixture", "-addext",
                        "subjectAltName=IP:8.8.8.8,IP:127.0.0.1,IP:2001:4860:4860::8888",
                        "-keyout", str(key), "-out", str(cert)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        def server(mode, address="8.8.8.8"):
            fixture = Fixture(address, ctx, mode)
            stack.callback(fixture.close)
            return fixture
        bad, good, silent, opaque = server("bad"), server("good"), server("silent"), server("opaque")
        unknown, local, policy = server("unknown"), server("bad", "127.0.0.1"), server("policy")
        good6 = server("good", "2001:4860:4860::8888")
        if "--adaptive" in sys.argv:
            adaptive(binary,root,cert,server,"--baseline" in sys.argv)
            return
        if long_test:
            cycles(binary, root, cert, good, good6, "--baseline" in sys.argv)
            return
        cold_start(binary, root, cert, good)
        if "--cold" in sys.argv:
            return
        second = server("bad-second")
        with core(binary, root, cert, [bad.url, second.url], [good.url]) as port:
            wait_status(root, good.url, "validating")
            for upstream, results in ((bad, ["bogus"] * 3), (second, ["valid", "bogus", "valid"])):
                wait_status(root, upstream.url, "rejected")
                until = time.monotonic() + 6
                while True:
                    rows = control(root, "/runtime?summary=1")["upstreams"]
                    row = next(r for r in rows if r["server"] == upstream.url)
                    assert row["dnssec"] == "rejected", row
                    if row["dnssec_tests"] == dict(zip(("13", "14", "15"), results)):
                        break
                    assert time.monotonic() < until, row
                    time.sleep(.05)
        for dropped in (False, True):
            mixed = server("mixed")
            mixed.second_started, mixed.release_second = threading.Event(), threading.Event()
            mixed.drop_second = dropped
            with core(binary, root, cert, [good.url], [mixed.url]) as port:
                try:
                    assert mixed.second_started.wait(8), mixed.hits
                    row = control(root, "/runtime?summary=1")["upstreams"][1]
                    assert row["dnssec"] == "rejected" and row["dnssec_tests"] == {
                        "13": "bogus", "14": "pending", "15": "pending"}, row
                    request(port, "signed-early.test", ip="192.0.2.2")
                    assert not mixed.hits["signed-early.test"] and good.hits["signed-early.test"]
                finally:
                    mixed.release_second.set()
                until = time.monotonic() + 8
                while True:
                    row = control(root, "/runtime?summary=1")["upstreams"][1]
                    assert row["dnssec"] == "rejected", row
                    if row["dnssec_tests"]["15"] != "pending":
                        break
                    assert time.monotonic() < until, row
                    time.sleep(.05)
                assert row["dnssec_tests"] == {
                    "13": "bogus", "14": "timeout" if dropped else "valid", "15": "valid"}, row
                request(port, "signed-after.test", ip="192.0.2.2")
                assert not mixed.hits["signed-after.test"]
        print("Immediate rejection, failover during checks and after valid/timeout: OK", flush=True)
        for logging in (False, True):
            (root / "config.json").write_text(json.dumps({"query_log_enabled": logging}))
            with core(binary, root, cert, [good.url]) as port:
                wait_status(root, good.url, "validating")
                for name in ("bogus.test", "ede-7-10.test", "ede-12.test", "ede-25.test",
                             "opaque.test", "ede-15.test", "ede-6-23.test", "ede-6-15.test", "ede-5.test"):
                    request(port, name, 2)
                stats = control(root, "/runtime?summary=1")
                assert stats["total"] == 9 and stats["dnssec_refusals"] == 4, (stats["total"], stats["dnssec_refusals"])
                assert stats["errors"] == stats["error_counts"]["other"] == 5, stats["error_counts"]
                journal = control(root, "/journal")
                assert len(journal) == (9 if logging else 0)
                if logging:
                    assert all(row["rcode"] == "SERVFAIL" for row in journal)
                    assert sorted(row["dnssec_ede"] for row in journal if "dnssec_ede" in row) == [6, 7, 12, 25]
        (root / "config.json").unlink()
        print("DNSSEC accounting with journal off/on: 4 refusals, 5 errors", flush=True)
        with core(binary, root, cert, [silent.url], [bad.url, good.url]) as port:
            wait_status(root,good.url,"validating")
            wait_status(root,bad.url,"rejected")
            request(port, "bogus-first.test", 2)
            assert not bad.hits["bogus-first.test"] and good.hits["bogus-first.test"]
            request(port, "unsigned-first.test", ip="192.0.2.2")
            assert not bad.hits["unsigned-first.test"], "known nonvalidator received a client query"
            request(port, "unsigned-first.test", ip="192.0.2.2")
            assert good.hits["unsigned-first.test"] == 1, "cache was bypassed"
            request(port, "signed-first.test", ip="192.0.2.2")
            request(port, "signed-ad.test", ip="192.0.2.2", ad=True)
        print("Primary timeout: bad fallback rejected, validating fallback works (AD and unsigned)", flush=True)
        with core(binary, root, cert, [silent.url], [bad.url]) as port:
            request(port, "bogus-no-safe-reserve.test", 2)
            stats = control(root, "/runtime?summary=1")
            assert stats["errors"] == 1 and not stats["dnssec_refusals"], stats["error_counts"]
        with core(binary, root, cert, [good.url]) as port:
            wait_status(root, good.url, "validating")
            request(port, "timeout.test", 2)
            stats = control(root, "/runtime?summary=1")
            assert stats["attempt_timeouts"] and stats["errors"] == 1 and not stats["dnssec_refusals"]
            print("Unanswered DoT query counted as DNS error", flush=True)
        with core(binary, root, cert, [bad.url], [good6.url]) as port:
            wait_status(root,bad.url,"rejected")
            wait_status(root,good6.url,"validating")
            request(port, "bogus-primary.test", 2)
            request(port, "unsigned-v6.test", ip="192.0.2.2")
            assert not bad.hits["unsigned-v6.test"]
            request(port, "bogus-cd.test", ip="192.0.2.1", cd=True)
        print("Nonvalidating primary, IPv6 validating reserve, explicit CD preserved", flush=True)
        rules = (f"# smartdns-profile test ordered 1 {bad.url} {good.url}\n"
                 "# smartdns-group-profile named test\n# smartdns-group *.named.test named\n"
                 f"# smartdns-group-dns manual {bad.url}\n# smartdns-group *.manual.test manual\n")
        with core(binary, root, cert, [bad.url], rules=rules) as port:
            wait_status(root,bad.url,"rejected")
            request(port, "bogus-only.test", 2)
            wait_status(root, good.url, "validating")
            request(port, "bogus.named.test", 2)
            request(port, "unsigned.named.test", ip="192.0.2.2")
            request(port, "bogus.manual.test", ip="192.0.2.1")
            runtime = control(root, "/runtime?summary=1")
            status = next(row for row in runtime["upstreams"] if row["pool"] == "primary")
            assert status["dnssec"] == "rejected" and status["state"] == "up" and not status["timeouts"], status
            assert not runtime["network_history"], runtime["network_history"]
            assert control(root, "/watchdog")["state"] == "up", "DNSSEC rejection would bypass Manager"
        rules = (f"# smartdns-profile test ordered 1 {unknown.url} {good6.url}\n"
                 "# smartdns-group-profile named test\n# smartdns-group *.named.test named\n")
        with core(binary, root, cert, [local.url], rules=rules) as port:
            wait_status(root,good6.url,"validating")
            request(port,"prefer-ready.named.test",ip="192.0.2.2")
            assert not unknown.hits["prefer-ready.named.test"]
        with core(binary, root, cert, [good.url], [good6.url]) as port:
            wait_status(root,good.url,"validating")
            wait_status(root,good6.url,"validating")
            try:
                good.mode = "silent"
                request(port,"transport-fallback.test",ip="192.0.2.2")
                assert good.hits["transport-fallback.test"] and good6.hits["transport-fallback.test"]
                stats = control(root, "/runtime?summary=1")
                assert stats["attempt_timeouts"] and not stats["errors"] and not stats["dnssec_refusals"]
            finally:
                good.mode = "good"
        with core(binary, root, cert, [local.url]) as port:
            request(port, "unsigned-local.test", ip="192.0.2.1")
        print("Named profile protected; manual Smart DNS and explicitly local DNS work", flush=True)
        # Both endpoints must first be eligible for a protected lookup.
        opaque.probe_mode = "good"
        with core(binary, root, cert, [opaque.url], [good.url]) as port:
            wait_status(root,opaque.url,"validating")
            wait_status(root,good.url,"validating")
            request(port, "signed-opaque.test", ip="192.0.2.2")
            assert opaque.hits["signed-opaque.test"] and good.hits["signed-opaque.test"]
            request(port, "unsigned-opaque.test", ip="192.0.2.2")
            request(port, "unconfirmed-opaque.test", 2)
        with core(binary, root, cert, [unknown.url]) as port:
            request(port, "bogus-unknown.test", 2)
            request(port, "unsigned-unknown.test", 2)
            assert not unknown.hits["unsigned-unknown.test"]
        with core(binary, root, cert, [policy.url]) as port:
            request(port, "bogus-policy.test", 2)
        print("Opaque SERVFAIL and inconclusive probe: only authenticated answers or unsigned delegation accepted", flush=True)


if __name__ == "__main__":
    main()
