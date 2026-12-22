#!/usr/bin/env python3
# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
"""The recovery file for a BIRD that has no RTR server in front of it.

rpki-client can write its result as a file that BIRD includes, with the ROAs in the
tables ROAS4 and ROAS6. This turns the assertions of a slurm.json into two static
protocols for the same tables:

    python3 scripts/bird.py out/slurm.json > /var/lib/rpki-client/recovery.conf

Your configuration needs one line, after the one that includes rpki-client's file:

    include "/var/lib/rpki-client/recovery*.conf";

It can stay there for good: with the asterisk in it, BIRD passes over it as long as
there is no such file. To undo everything, remove the file.

Either way, run "birdc configure". BGP channels with "import table on" check their
routes again by themselves; the others do after "birdc reload in all".

BIRD can only add ROAs this way. The filters of the slurm.json, which take new ROAs
for AS 0 out again, need an RTR server; a route with its own ROA back is Valid
without them.
"""
import json
import sys

with open(sys.argv[1]) as f:
    slurm = json.load(f)
roas = slurm["locallyAddedAssertions"]["prefixAssertions"]
print("# %d ROAs. %s" % (len(roas), roas[0].get("comment", "") if roas else "Nothing to bring back."))
for family, version in (("4", "."), ("6", ":")):
    # BIRD numbers protocols without a name in the order it meets them and matches
    # them by that number when it reloads. A name keeps yours from being restarted.
    print("protocol static recovery%s {\n\troa%s { table ROAS%s; };" % (family, family, family))
    for r in roas:
        if version in r["prefix"]:
            length = r.get("maxPrefixLength", r["prefix"].split("/")[1])
            print("\troute %s max %s as %d;" % (r["prefix"], length, r["asn"]))
    print("}")
