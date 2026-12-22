#!/usr/bin/env python3
# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
"""The state root of a day, computed from docs/FORMAT.md alone.

A second implementation that shares no code with the Go program and needs nothing
but the standard library. Usage: root.py <directory with the day's files>
"""
import bz2
import glob
import gzip
import hashlib
import ipaddress
import json
import os
import re
import sys

REGISTRIES = ["afrinic", "apnic", "arin", "lacnic", "ripencc"]


def read(pattern):
    """Bytes of the one file that matches, uncompressed."""
    (path,) = glob.glob(pattern)
    opener = {".gz": gzip.open, ".bz2": bz2.open}.get(os.path.splitext(path)[1], open)
    with opener(path, "rb") as f:
        return f.read()


def tree(lines):
    """Merkle Tree Hash of RFC 6962 section 2.1."""
    level = [hashlib.sha256(b"\0" + line.encode()).digest() for line in lines]
    if not level:
        return hashlib.sha256().hexdigest()
    while len(level) > 1:
        pairs = [hashlib.sha256(b"\1" + level[i] + level[i + 1]).digest() for i in range(0, len(level) - 1, 2)]
        level = pairs + level[len(pairs) * 2:]
    return level[0].hex()


def registrations(registry, data):
    records, smallest, header, summary = [], {}, None, {}
    for line in data.decode().splitlines():
        line = line.strip(" \t\r")
        if not line or line[0] == "#":
            continue
        f = line.split("|")
        if header is None:
            header = f
            continue
        if len(f) == 6 and f[5] == "summary":
            summary[f[2]] = int(f[4])
            continue
        kind, start, value = f[2], f[3], str(int(f[4]))
        start = str(int(start)) if kind == "asn" else str(ipaddress.ip_address(start))
        group = f[7] if len(f) > 7 else ""
        resource = "/".join((kind, start, value))
        if group:
            smallest[group] = min(smallest.get(group, resource), resource)
        records.append((f[0], kind, start, value, f[1].upper(), f[5], f[6], group))
    assert header[1] == registry and int(header[3]) == len(records) == sum(summary.values()), registry
    return sorted({"|".join(r[:7] + (smallest.get(r[7], ""),)) for r in records})


def payloads(data):
    out = {r: set() for r in REGISTRIES}
    for roa in json.loads(data)["roas"]:
        registry = {"ripe": "ripencc"}.get(roa["ta"], roa["ta"])
        asn = re.sub("^AS", "", str(roa["asn"]))
        prefix = ipaddress.ip_network(roa["prefix"])
        if registry in out:
            out[registry].add("|".join((registry, str(prefix), str(roa["maxLength"]), asn)))
    return {r: sorted(lines) for r, lines in out.items()}


def main(directory):
    name = os.path.basename(glob.glob(os.path.join(directory, "delegated-ripencc-extended-*"))[0])
    day = re.search(r"\d{8}", name).group()
    vrps = payloads(read(os.path.join(directory, "vrps.json*")))
    leaves = []
    print("date", "-".join((day[:4], day[4:6], day[6:])))
    for r in REGISTRIES:
        reg = registrations(r, read(os.path.join(directory, "delegated-%s-extended-%s*" % (r, day))))
        for kind, lines in (("reg", reg), ("vrp", vrps[r])):
            root = "sha256:" + tree(lines)
            leaves.append("%s %s %d %s" % (r, kind, len(lines), root))
            print("  %-8s %-4s %8d  %s" % (r, kind, len(lines), root))
    print("root sha256:" + tree(leaves))


if __name__ == "__main__":
    main(sys.argv[1])
