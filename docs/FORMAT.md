# State format, version 1

This is everything needed to compute a day's root from public files with a
program of your own. `scripts/root.py` does it in about a hundred lines of Python
without any library, and gets the same root as the Go program.

Nothing in the format depends on who computes it, when, or with what tool.

## 1. Inputs of a day D

* **Five registry files**: the delegated-extended files of D from AFRINIC, APNIC,
  ARIN, LACNIC and the RIPE NCC, `delegated-<registry>-extended-<YYYYMMDD>`. Anyone
  can fetch them, years later too (`internal/fetch` has the addresses). Some are
  stored compressed; everything below is about the uncompressed bytes.
* **`vrps.json`**: the validated ROA payloads (VRPs) that an RPKI validator produced
  from the five registries' trust anchors, as `rpki-client -j` or `routinator vrps
  -f json` writes them. What a validator holds depends on the minute and on what it
  could reach, so each day's file is published with the log.

A file is used only if it is intact. Otherwise it counts as missing (section 6).

**A registry file** follows the [RIR statistics exchange format](https://ftp.ripe.net/pub/stats/ripencc/RIR-Statistics-Exchange-Format.txt)
with the [extensions](https://ftp.apnic.net/stats/apnic/README-EXTENDED.TXT) for
holders and free space. White space at the end of a line, empty lines and lines that
begin with `#` are skipped. Fields are separated by `|`.

* The first line is the header, `version|registry|serial|records|startdate|enddate|UTCoffset`.
  The version begins with 2, the registry is the right one, and `records` is the
  number of records in the file. The dates are not compared with D, because the
  registries fill them in differently.
* A line of six fields that ends in `summary` is a summary,
  `registry|*|type|*|count|summary`. For every type that occurs, `count` is the
  number of its records.
* Every other line is a record, `registry|cc|type|start|value|date|status`, mostly
  followed by `|opaque-id`; anything after that is ignored. The registry is the right
  one, type and status are among those of section 2, `cc` is empty or two characters,
  `date` is empty or eight digits. The range lies inside the number space: `value` is
  at least 1, or for IPv6 a prefix length with no host bits set in `start`.

Both counts are of records as they stand, before duplicates are dropped.

**`vrps.json`** names the time of validation. Every entry of `roas` has a prefix
without host bits and a `maxLength` from the prefix length up to 32 or 128. Where
rpki-client wrote its digest `ccr_vrps_hash`, the VRPs give that digest (section 5).

## 2. Lines

Text is UTF-8 with one line per fact. Lines within a component are unique and
sorted by byte value (`LC_ALL=C sort -u`).

**Registrations** (`reg`). One line per record of the file, whatever its status:

    <registry>|<type>|<start>|<value>|<cc>|<date>|<status>|<holder>
    ripencc|asn|3333|1|NL|19940519|allocated|asn/12654/1

* `registry` is `afrinic`, `apnic`, `arin`, `lacnic` or `ripencc`.
* `type` is `asn`, `ipv4` or `ipv6`.
* `start` is the first number: decimal for AS numbers, dotted quad for IPv4,
  RFC 5952 text for IPv6.
* `value` is the count of numbers (AS numbers, IPv4) or the prefix length (IPv6),
  in decimal without leading zeros.
* `cc` is in upper case. `date` is the file's `YYYYMMDD` as it stands, `00000000`
  included. Both are empty where the file leaves them empty.
* `status` is `allocated`, `assigned`, `available` or `reserved`.
* `holder` tells which records belong together. Registries mark that with an opaque
  id, but some generate all ids anew every day, so the ids themselves would make
  every line change daily. The holder is therefore written as one of its own
  resources: of all records in the file with the same opaque id, the smallest
  `<type>/<start>/<value>` by byte value. In the example that is `asn/12654/1`, which
  as text comes before `asn/3333/1`. The field is empty where the record has no
  opaque id.

**Validated ROA payloads** (`vrp`). One line per VRP:

    <registry>|<prefix>|<maxLength>|<ASN>
    ripencc|193.0.0.0/21|21|3333

`registry` is the trust anchor, `ta` in the file; `ripe` there is `ripencc` here. VRPs
under any other trust anchor are left out. The prefix is dotted-quad or RFC 5952
text. The AS number is decimal, without the `AS` that some validators write. The
expiry times that rpki-client adds are kept beside the state and are not part of it:
they move every day even when nothing changes.

## 3. Roots

All trees are the Merkle Tree Hash of RFC 6962 section 2.1 with SHA-256: a leaf is
`SHA-256(0x00 || line)` without the line feed, a node is
`SHA-256(0x01 || left || right)`, and the tree of n leaves splits at the largest
power of two smaller than n.

There are ten **components**, in this order: `afrinic reg`, `afrinic vrp`,
`apnic reg`, `apnic vrp`, `arin reg`, `arin vrp`, `lacnic reg`, `lacnic vrp`,
`ripencc reg`, `ripencc vrp`. The root of a component is the tree over its lines.

The **state root** is the tree over the ten component lines

    <registry> <class> <number of lines> sha256:<component root>
    ripencc vrp 383916 sha256:e3e90fb2901a8da97ed0751a0328531a5b0f9d0fa5367ffb4377717564f21154

Hashes are written in lower-case hex. One registry's component can be compared,
proven or carried over without the others.

## 4. Differences

`diff/<D>` lists every line that differs from the previous day of the log, by
component in the order above, and within a component by byte value of the line:

    - <class> <line>
    + <class> <line>

Applied to the earlier state it gives the later one; undone, the earlier. With the
newest state and the differences, every past state can be rebuilt
(`mirror at`), and `mirror verify` does so for the whole log.

`changes/<D>.txt` explains the same differences by number instead of by line:
added, withdrawn, changed, moved between registries, a new holder label, or a
change inside the free pool. A range that is merely split or merged is no change.

## 5. Log entry

`log/<D>` is

    number-resource state log v1
    date: <D>
    previous: sha256:<SHA-256 of the previous entry's file>      ("none" in the first)
    root: sha256:<state root>
    component: <component line> as-of <day it was last intact>   (ten times)
    vrps-at: <time of validation, from vrps.json>                (left out on a day without one)
    ccr-vrps: <digest>
    input: sha256:<SHA-256> <bytes> <file name>                  (one per input)
    diff: sha256:<SHA-256 of diff/D> removed <n> added <n>       (not in the first)

`ccr-vrps` is the base64 SHA-256 of all VRPs in the canonical form of
draft-ietf-sidrops-rpki-ccr (ROAPayloadState). rpki-client prints the same value as
`ccr_vrps_hash`: whoever runs a validator can compare it without this program.

`log/<D>.sig` is an SSH signature over the file (`ssh-keygen -Y sign -n state-log`).
Each entry carries the hash of the one before it, so a signature on the newest entry
covers the whole log.

## 6. A file that is missing or broken

The component keeps its last intact lines, and its `as-of` date stays at that day. So
it is, too, when the validator found nothing at all under one of the trust anchors.
A registry that stops publishing, or publishes a broken file, leaves the state
standing as it was last verified.

## 7. Proof for a SLURM file

`proof.json` holds, for each assertion of the SLURM file, the VRP line, its index in
its component and its audit path (RFC 6962 section 2.1.1). With the log entry of that
day this proves that each assertion was a VRP of the logged state. RFC 8416 section 6
asks relying parties to make sure of the authenticity and integrity of the SLURM
files they use, and leaves the means open; this is one.

## 8. Witness statement

    number-resource state witness v1
    date: <D>
    root: sha256:<the root the witness computed>
    witness: <name in WITNESSES>
    basis: <where the input files came from>

with an SSH signature (`ssh-keygen -Y sign -n state-witness`). `WITNESSES` lists the
keys in the allowed_signers format of ssh-keygen.
