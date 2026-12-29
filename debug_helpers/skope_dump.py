#!/usr/bin/env python3
"""Decode skope egress_map keys into dotted-quad IPs.

Reads the raw key bytes from `bpftool -j map dump`, so it verifies the
struct layout rather than trusting bpftool's BTF pretty-printer.

Usage:  python3 skope_dump.py [map_id]

If map_id is omitted, find the map named "egress_map" via bpftool.
"""
import json
import socket
import struct
import subprocess
import sys

MAP_NAME = "egress_map"


def find_map_id(name):
    out = subprocess.check_output(["sudo", "bpftool", "-j", "map", "show"], text=True)
    for m in json.loads(out):
        if m.get("name") == name:
            return str(m["id"])
    raise SystemExit(f"map {name!r} not found; is the probe loaded?")


map_id = sys.argv[1] if len(sys.argv) > 1 else find_map_id(MAP_NAME)

out = subprocess.check_output(
    ["sudo", "bpftool", "-j", "map", "dump", "id", map_id],
    text=True,
)
rows = json.loads(out)

print(f"{'cgroup':<10} {'dst_ip':<16} {'port':<7} {'bytes':<16} pad")
print("-" * 60)

for r in rows:
    kb = bytes(int(x, 16) for x in r["key"])
    vb = bytes(int(x, 16) for x in r["value"])

    cgroup_id = struct.unpack("<Q", kb[0:8])[0]   # native u64
    dst_ip    = socket.inet_ntoa(kb[8:12])        # 4 bytes, network order
    dst_port  = struct.unpack(">H", kb[12:14])[0] # network order -> host
    pad       = kb[14:16].hex()
    nbytes    = struct.unpack("<Q", vb[0:8])[0]

    print(f"{cgroup_id:<10} {dst_ip:<16} {dst_port:<7} {nbytes:<16} {pad}")
