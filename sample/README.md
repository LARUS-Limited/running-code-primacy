# The sample days

Everything here is public data, kept so that the days can be recomputed without a network.

* `2026-12-20/`, `2026-12-21/`: the delegated-extended files of the five registries, byte for byte as published (some registries store them uncompressed; those are packed with bzip2 here, and all hashes are over the uncompressed bytes). `vrps.json` is the output of rpki-client 9.9 over the certificates that the RIPE NCC archived on the morning of that day. `scripts/replay-rpki.sh` makes it again.
* `log/`, `diff/`, `changes/`: what `runningcode mirror build` makes of them, signed by the key in `OPERATORS`. The formats are in `docs/FORMAT.md`.
* `routes/`: the RIS whois dumps of 2026-12-22 14:31 UTC, one line per origin, prefix and number of peers that see the route.

Compiled by Lu Heng (卢恒), [heng.lu](https://heng.lu/), for the running prototype of his [Note 65, Running-Code Primacy](https://heng.lu/running-code-primary-the-patch-needed-to-preserve-the-internet-original-design/).
