#!/usr/bin/env python3
# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
"""The recovery file for a BIRD that has no RTR server in front of it.

rpki-client can write its result as a file that BIRD includes, with the ROAs in the
tables ROAS4 and ROAS6. This turns the assertions of a slurm.json into two static
protocols for the same tables. Include the output after rpki-client's file:

    python3 scripts/bird.py out/slurm.json > recovery.conf

BIRD can only add ROAs this way. The filters of the slurm.json, which take new ROAs
for AS 0 out again, need an RTR server; a route with its own ROA back is Valid
without them.
"""
import json
import sys

with open(sys.argv[1]) as f:
    slurm = json.load(f)
roas = slurm["locallyAddedAssertions"]["prefixAssertions"]
print("# %d ROAs, %s" % (len(roas), roas[0]["comment"] if roas else "nothing to bring back"))
for family, version in (("4", "."), ("6", ":")):
    print("protocol static {\n\troa%s { table ROAS%s; };" % (family, family))
    for r in roas:
        if version in r["prefix"]:
            length = r.get("maxPrefixLength", r["prefix"].split("/")[1])
            print("\troute %s max %s as %d;" % (r["prefix"], length, r["asn"]))
    print("}")
