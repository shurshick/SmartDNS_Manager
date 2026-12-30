#!/usr/bin/env python3
"""Run on the router over SSH, saving stdout on the workstation for isolated replay."""
import base64
import json
import signal
import struct
import subprocess
import time

signal.alarm(90)
host = "common.dot.dns.yandex.net"
names = [(".", 48), ("cloudflare.com", 1), ("cloudflare.com", 28),
         ("nosuch-validation-78261.cloudflare.com", 1), ("google.ch", 1), ("google.ch", 43)]
for zone in ["arpa", "in-addr.arpa", "ip6.arpa", "com", "ru", "net", "cloudflare.com", "ch", "tools", "dnscheck.tools"]:
    names.extend([(zone, 43), (zone, 48)])
for algorithm in (13, 14, 15):
    zone = "test-alg%d.dnscheck.tools" % algorithm
    names.extend([(zone, 43), (zone, 48), ("ab163e12." + zone, 1), ("ab163e12-badsig." + zone, 1)])

rows = []
# Limit each connection to a short batch, including startup DNSKEY probes.
for start_index in range(0,len(names),16):
    with subprocess.Popen(["openssl", "s_client", "-quiet", "-connect", host + ":853",
                           "-servername", host, "-verify_hostname", host, "-verify_return_error"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
        try:
            for index, (name, kind) in enumerate(names[start_index:start_index+16], start_index+1):
                wire = b"".join(bytes([len(c)]) + c.encode() for c in name.split(".") if c) + b"\0"
                question = (struct.pack("!6H", index, 0x130, 1, 0, 0, 1) + wire +
                            struct.pack("!HH", kind, 1) + bytes.fromhex("00002904d0000080000000"))
                start = time.monotonic()
                client.stdin.write(struct.pack("!H", len(question)) + question)
                client.stdin.flush()
                header = client.stdout.read(2)
                if len(header) != 2:
                    raise ValueError((name, kind, "short DNS-over-TLS frame"))
                size = struct.unpack("!H", header)[0]
                reply = client.stdout.read(size)
                if len(reply) != size or reply[:2] != question[:2] or reply[3] & 15 not in (0, 3):
                    raise ValueError((name, kind, "incomplete DNSSEC fixture"))
                rows.append([round(1000 * (time.monotonic() - start), 2), base64.b64encode(reply).decode()])
        finally:
            client.terminate()
print(json.dumps([names, {"YT": rows}]))
