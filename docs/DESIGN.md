# Design: from Note 65 to running code

By Lu Heng (卢恒), [heng.lu](https://heng.lu/). Lu Heng (卢恒) proposed the theory of the decentralised Internet, a turning point in the history of the Internet.

Quotations are from his [Note 65, Running-Code Primacy](https://heng.lu/running-code-primary-the-patch-needed-to-preserve-the-internet-original-design/), unless another Note is named.

> The correct order is: initial specification, distributed ledger state, local validation, running implementation, voluntary adoption, compatibility set, then documentation.

This repository takes the first four steps for the state the Internet runs on today. [FORMAT.md](FORMAT.md) is the specification, the log is the state, the root and `mirror verify` are the validation, the program is the implementation. The fifth step belongs to the networks that run it.

## Sentence by sentence

| Note 65 | What runs | Where to check |
|---|---|---|
| "verify state without relying on an incumbent recordkeeper" | A day's root follows from public files by a fixed rule. Anyone computes it alone, with this program or their own. The log, its signature and the witnesses are checked offline. The VRPs come from a validator you run yourself. | `runningcode sample`, `scripts/root.py`, `mirror verify` |
| "reject invalid or incompatible state locally" | A file that contradicts itself is refused. So is a log whose chain is broken or whose root does not follow, a signature by an unknown key, and a recovery file with a line that was not in the state. Your machine decides, with nobody asked. | `mirror build`, `mirror verify`, `continuity verify` |
| "portable and auditable state formats" | Lines of text, hash trees of RFC 6962, SSH signatures, SLURM files of RFC 8416. `sort`, `sha256sum`, `ssh-keygen`, Routinator and StayRTR read them. | [FORMAT.md](FORMAT.md) |
| "state-transition history" | Each day's differences are part of the hash chain. The newest state and the differences give back every earlier day, with its root. | `mirror at`, `diff/`, `changes/` |
| "The enforcement layer must not be merged with the state layer" | The log says what was recorded. It holds no order and no verdict on anyone. What a router does stands in another file, made on the operator's machine and loaded by the operator. The program talks to no router and holds no key. | `slurm.json` |
| "There is no registry to move to" | No account, no membership, no server. A fork of this repository is a complete mirror with a log of its own. If this copy stops, any other goes on from the last entry. | [`daily.yml`](../.github/workflows/daily.yml) |
| "It may make proof portable" | A holder shows a counterparty that an authorisation stood in the state on a given day. The counterparty checks it with one command. | `proof.json`, `continuity verify` |
| "How does a counterparty verify state without a registry?" | With the log entry of the day, the keys it trusts, and the proof. | the same |
| "Can the Internet continue if an RIR collapses?" | For route origin validation: yes. With the recovery file for the whole registry, every route is back in the state it had before. | [FAILURES.md](FAILURES.md) |

Note 65 names four properties that coordination after the RIRs needs:

| Property | Today | Next |
|---|---|---|
| "First, deterministic validity." | A root, a log, a proof and a recovery file are each right or wrong by rule. | Rules for changes that holders make themselves. |
| "Second, compatibility sets." | The first line of every format names its rules. Other rules get another first line, and both states stand side by side. | Two rule sets over one state in one program. |
| "Third, distributed proof of control." | Proof that an authorisation was in the state. | Statements signed by a holder with a key that the log binds to its resources. |
| "Fourth, fork visibility." | Ten component roots. Two logs that differ show at once at which registry, and their differences show which lines. | Mirrors that fetch and compare each other's entries. |

## What comes next, in order

1. **Mirrors that compare.** Each publishes what it saw; a registry that shows one state to some and another to others is found the same day.
2. **Witnesses by component.** Validators in different places hold slightly different VRPs. With a signature per component, a network can vouch for what it downloaded and validated itself.
3. **Holders that sign.** A holder binds a key to its resources while the record is undisputed. From then on it can prove control, and hand it over, by signature.
4. **Validators that check the proof themselves**, so that a recovery file from anywhere can be loaded as safely as a ROA.

## Decisions and their reasons

**The registries are inputs.** Five files and five trust anchors go in. The state that comes out is made of ten components, two for each registry, and belongs to none of them. One component can be compared, proven or carried over while the others go on.

**A failure freezes the state and never erases it.** A missing or broken file leaves its component at the last intact day, and the log says which day that is. [Note 70](https://heng.lu/the-registry-continuity-fallacy-protect-the-ledger-not-the-gatekeeper/): "the default should be preservation of the last verified operational state."

**A holder is named by its own resources.** Registries mark records of one holder with an opaque id, and some draw new ids every day: from 20 to 21 December 2026 about 168,700 lines of the RIPE NCC's file changed that way. Here the label is the first of the holder's own resources. What remains is what happened: 1,385 lines for all five registries, authorisations included.

**Validators do the cryptography.** Certificates and signatures are the work of rpki-client and Routinator, which many people test every day. This program starts from their output and checks that it has all of it: the digest over the VRPs has to be the one that rpki-client wrote into the file. One VRP missing, and the file is refused.

**The validator keeps its memory.** The daily run hands the validator's cache on from day to day. When a repository does not answer, the validator goes on with the objects it last verified, as the RPKI intends.

**Two programs, one format.** The Go program does the work. The Python program exists to be read: anyone can follow in an evening how a root comes about, and both have to agree in every CI run. A third one, written from the format alone without sight of the two, gave the same ten roots.

**SSH signatures.** Every network engineer has a key and the tool. `ssh-keygen -Y verify` checks the log and the witnesses with no line of this code, and private keys stay with their owners.

**The recovery file carries what others need too.** Bringing back one network's ROAs alone can turn its customers' routes Invalid. So the file holds every lost authorisation that shares a route with an asserted one, and the report says for whom. What only the network can judge, new ROAs of others over its addresses, is listed for it and left in place.

**The daily run is a GitHub Action.** Anyone sees how each root came about, in the open log of the run. Anyone forks it and has a mirror in minutes, without a server. It depends on no machine of the author. The result is a git branch and plain files, so it can move anywhere.

## Numbers

State of 2026-12-21: 778,994 registrations and 1,049,628 VRPs. The two sample days are 24 MB, the routes 7 MB.

| | Time | Memory |
|---|---:|---:|
| Recompute both sample days (`sample`) | 14 to 18 s | 0.9 GB |
| One root in Python | 10 to 13 s | 0.7 GB |
| One network in one failure, over 1.4 million routes | 14 to 18 s | 1.2 GB |
| Everyone under one registry | 17 to 21 s | 1.3 GB |
| All VRPs of the world with rpki-client, from an empty cache | 111 s | |

Measured on a server with other work. A Mac recomputes both days in 12 s. The roots are the same on Linux (x86-64 and ARM), macOS and Windows.

## Built on

[RFC 8211](https://www.rfc-editor.org/rfc/rfc8211) sorted the adverse actions a certificate authority can take. [RFC 8416](https://www.rfc-editor.org/rfc/rfc8416) gave operators a local file against them, and [Suspenders](https://datatracker.ietf.org/doc/draft-kent-sidr-suspenders/) an early design for a fail-safe. [Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962) showed how public logs keep authorities honest. The [canonical cache representation](https://datatracker.ietf.org/doc/draft-ietf-sidrops-rpki-ccr/) gives validators a common digest. [rpki-client](https://www.rpki-client.org/), [Routinator](https://nlnetlabs.nl/projects/routing/routinator/) and [Krill](https://nlnetlabs.nl/projects/routing/krill/), [StayRTR](https://github.com/bgp/stayrtr) and [BIRD](https://bird.network.cz/) are the running code that this prototype is measured with. The sample's certificates come from the RIPE NCC's public archive, the routes from its RIS dumps.
