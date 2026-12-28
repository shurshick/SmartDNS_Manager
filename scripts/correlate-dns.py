#!/usr/bin/env python3
"""Join exported failed address attempts with tcpdump -tt -nn text on the same host."""
import argparse
import collections
import ipaddress
import json
import re
import sys

LINE = re.compile(r"^(\d+)\.(\d+)\s+.*?\bIP6? (\S+) > (\S+): (.*)$")


def endpoint(value):
    host, port = value.rsplit(".", 1)
    return ipaddress.ip_address(host), int(port)


def correlate(journal, lines):
    flows = collections.defaultdict(list)
    for event in journal:
        for attempt in event.get("attempts", []):
            udp = attempt.get("server", "").startswith(("quic://", "h3://", "https3://"))
            for addr in attempt.get("address_attempts", []):
                if addr.get("cancelled"):
                    continue
                start = addr.get("started_unix_ms")
                local = addr.get("local_port")
                remote = addr.get("remote_port")
                if not (start and local and remote):
                    continue
                duration = sum(addr.get(k, 0) for k in ("tcp_ms", "tls_ms", "exchange_ms"))
                key = (udp, ipaddress.ip_address(addr["ip"]), remote, local)
                flows[key].append(dict(id=event["id"], watchdog=bool(event.get("watchdog")),
                    start=start, duration_ms=duration, ip=addr["ip"], port=remote,
                    local_port=local, protocol="UDP" if udp else "TCP",
                    sent=0, received=0, resets=0, inbound_data=0))
    if not flows:
        raise ValueError("No timed address attempts with ports in journal")
    parsed = 0
    for line in lines:
        match = LINE.match(line)
        if not match:
            continue
        seconds, fraction, source, dest, info = match.groups()
        udp = info.startswith("UDP")
        if not udp and not info.startswith("Flags"):
            continue
        try:
            src, dst = endpoint(source), endpoint(dest)
        except ValueError:
            continue
        parsed += 1
        ms = int(seconds)*1000 + int(fraction[:3].ljust(3, "0"))
        for direction, remote, local in (("sent", dst, src), ("received", src, dst)):
            for row in flows.get((udp, *remote, local[1]), ()):
                delta = ms - row["start"]
                if 0 <= delta <= row["duration_ms"] + 1:
                    row[direction] += 1
                    if direction == "received":
                        row["resets"] += int(bool(re.search(r"Flags \[[^]]*R", info)))
                        if re.search(r"\blength [1-9]", info):
                            row["inbound_data"] += 1
                            row.setdefault("first_data_ms", delta)
    if not parsed:
        raise ValueError("Expected numeric tcpdump -tt -nn TCP or UDP lines")
    return sorted((row for group in flows.values() for row in group), key=lambda x: x["start"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=argparse.FileType("r", encoding="utf-8-sig"))
    parser.add_argument("packets", type=argparse.FileType("r"), nargs="?", default=sys.stdin)
    args = parser.parse_args()
    try:
        for item in correlate(json.load(args.journal), args.packets):
            print(json.dumps(item))
    except ValueError as exc:
        parser.error(str(exc))
