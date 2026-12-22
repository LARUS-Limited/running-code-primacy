# What happens when a registry's certificates fail

By Lu Heng (卢恒), [heng.lu](https://heng.lu/).

A validator turns the certificates under five trust anchors into validated ROA payloads (VRPs): prefix, maximum length, origin AS. A router compares each route with them and gets one of three answers ([RFC 6811](https://www.rfc-editor.org/rfc/rfc6811) section 2):

* **NotFound**: no VRP covers the route's prefix;
* **Valid**: some covering VRP matches it, with the same origin and a maximum length that allows it;
* **Invalid**: VRPs cover it and none matches.

Everything below follows from that. What a failure does to a route depends on which VRPs go, which stay, and which come.

## The three modes

### `expire`: a certificate lapses, or nothing is renewed

Objects in the RPKI carry their own end. Certificates have a last day. Manifests and CRLs have a `nextUpdate`, hours to days away, and past it the validator treats the publication point as failed; it goes on with cached objects only until those are stale too ([RFC 9286](https://www.rfc-editor.org/rfc/rfc9286) section 6.6). When the trust anchor's certificate is unusable, everything under it goes at once.

The VRPs are then **absent**. A route that was Valid is **NotFound**. It becomes Invalid only if some other VRP still covers it.

NotFound routes are accepted, and [RFC 7115](https://www.rfc-editor.org/rfc/rfc7115) section 5 advises operators to go on using them. What is lost is protection. A hijack of the prefix is NotFound as well, and so is every route that was Invalid until then.

*How long it takes.* This is how long the manifests and CRLs in each registry's own repository run from signature to `nextUpdate`, in the RIPE NCC's archive of 21 December 2026. When the registry stops signing, the last of its ROAs is gone within the longest of these times:

| Registry | Signature to end |
|---|---:|
| AFRINIC | 48 h |
| APNIC | 168 h |
| ARIN | 28 to 72 h |
| LACNIC | 96 to 144 h |
| RIPE NCC | 24 h |

The last day of a ROA's own certificate says nothing about this: it is often a year away. And a CA below the registry cannot outlast it. JPNIC's manifests run for 720 hours, yet everything under JPNIC ends with the 168 hours of APNIC's manifest above it.

*The way down.* The VRPs do not all go together. Each ends with the shortest-lived object on its path: a manifest or CRL of the registry or of a member that runs its own CA, or the ROA itself. If a covering VRP outlives a route's own, the route is Invalid for that time. `simulate -mode expire` follows every route through it, as if nothing under the trust anchor were signed again by anyone. On the state of 2026-12-21, counted from its validation at 05:31:26 UTC:

| Registry | First route without its ROA | All of them | Routes that pass through Invalid | For up to |
|---|---:|---:|---:|---:|
| AFRINIC | 8 h 48 min | 43 h 14 min | 26 | 34 h 03 min |
| APNIC | 7 h 26 min | 166 h 44 min | 1,102 | 145 h 41 min |
| ARIN | 7 h 38 min | 56 h 28 min | 0 | |
| LACNIC | 35 min | 89 h 02 min | 28 | 9 h 17 min |
| RIPE NCC | 5 h 41 min | 18 h 29 min | 40 | 12 h 03 min |

These times move with the hour at which each registry last signed. On the state of the day before, the last ROA goes after 43 h 16 min (AFRINIC), 166 h 11 min (APNIC), 32 h 31 min (ARIN), 113 h 04 min (LACNIC) and 15 h 31 min (RIPE NCC).

*What comes in.* The report also counts the routes that were Invalid, turn NotFound, and compete with a route that was Valid: another AS, the same prefix or one inside it. A router that takes them can prefer them, and always does for the more specific ones. For AFRINIC there are 216 of them among 300.

### `revoke`: the registry takes your certificate back

Revoking a CA certificate takes everything issued under it: your ROAs and those of your customers below you ([RFC 8211](https://www.rfc-editor.org/rfc/rfc8211) A-1.5.1). Again the VRPs are absent, so your routes are **NotFound**, or in the words of A-4.1.1, "Invalid (if there is another ROA for the same prefix, but with a different AS number)". The case to look at is the ROA of an upstream or a former holder over a larger prefix around yours.

### `as0`: it also signs ROAs for AS 0 over your addresses

A ROA for AS 0 says that the prefix is not to be routed. No route can match it ([RFC 6811](https://www.rfc-editor.org/rfc/rfc6811) section 2), but it covers the prefix. With your own ROAs gone, your routes are **Invalid**, and every network that rejects Invalid drops them. This is the failure that cuts connectivity.

The two halves have to come together. A ROA for AS 0 "has a lower relative preference than any other ROA that has a routable AS as its subject" ([RFC 6483](https://www.rfc-editor.org/rfc/rfc6483) section 4): as long as your certificate and your ROAs stand, routes with a matching ROA stay Valid. Your routes *without* a ROA turn Invalid at once.

Registries sign ROAs for AS 0 today, for addresses they have not handed out. APNIC [has done so since 2020](https://blog.apnic.net/2020/09/02/policy-prop-132-as0-for-unallocated-space-deployed-in-service), under a trust anchor that an operator adds by choice.

## It has happened

* **18 November 2026, trust anchor.** The RIPE NCC published a new trust anchor certificate at 14:10 UTC that was valid from 14:25:43. Validators that keep the previous certificate in such a case (rpki-client, [RFC 10097](https://www.rfc-editor.org/rfc/rfc10097)) went on. Routinator dropped the whole tree; [one operator's log](https://github.com/NLnetLabs/routinator/issues/1169) shows 377,534 VRPs withdrawn at 14:14 and back at 14:36. Route collectors saw [thousands of Invalid routes](https://blog.cloudflare.com/bgp-during-rpki-outage/) spread that are otherwise filtered. The same event on the state of 21 December, over all routes RIS sees: 355,560 routes from Valid to NotFound, 21,892 from Invalid to NotFound.
* **20 September 2026, staleness.** AFRINIC did not sign a CRL again before the old one ran out, "causing all subordinate products to become invalid" ([The Global RPKI Report](https://www.bsd.nl/publications/Global_RPKI_Report_2026_Q3.pdf), page 10). The CRL covered the scope of its primary online CA.
* **20 November 2022, staleness.** The manifest and CRL above all of AFRINIC's hosted members ran out at 00:03 UTC and were signed again [at 07:15](https://seclists.org/nanog/2022/Nov/138). [Three quarters of its ROAs](https://packetvis.com/blog/rpki-trust-anchor-malfunctions/) were gone for those seven hours.
* **26 January to 1 February 2022, staleness.** A full disk kept JPNIC's new CRLs and manifests out of its repository, and routes with its ROAs were ["Not found"](https://www.nic.ad.jp/ja/topics/2022/20220202-01.html) (in Japanese). In the RIPE NCC's archive JPNIC has 884 VRPs on 30 January and 680 on 1 February. Six of the missing ones were AS2497's. Their own certificates ran until October; what ended them on 31 January was a manifest two levels above.
* **1 April 2020, authorisations.** After a software update at the RIPE NCC its own system deleted 2,669 ROAs, for addresses that by its [post-mortem](https://lists.ripe.net/pipermail/routing-wg/2020-April/004072.html) "never left the RIPE Registry". Staff found out the next morning. The [README](../README.md#when-it-happens) plays this day again from the archive.
* **23 February 2020, staleness.** A disk problem at the RIPE NCC stopped publication, the CRL ran out, and with it, in the [registry's words](https://www.ripe.net/ripe/mail/archives/routing-wg/2020-February/004017.html), "all underlying objects also expired". It was repaired on the evening of the 24th.
* **6 April 2019, staleness.** AFRINIC's CRL and manifest expired. [An operator that had begun to drop Invalid on 1 April](https://www.mail-archive.com/rpki-discuss@afrinic.net/msg00033.html) named the two effects on a network like that: a route can turn Invalid under a ROA from another trust anchor, and a mis-origination that was dropped as Invalid turns Not Found and can win. On the state of 21 December 2026 the first would happen to no route under AFRINIC. The second could happen with 216.

In each case the state was sound and the recordkeeping failed.

## What the recovery file does

It is a SLURM file ([RFC 8416](https://www.rfc-editor.org/rfc/rfc8416)), the standard way to tell a validator or RTR server something of your own. The RFC names the purpose: to "protect routes from adverse actions [RFC8211], until the results of such actions have been addressed".

* **It asserts the VRPs that went**, as they were in the last intact state.
* **It asserts those of others that have to come back with them.** Bring back only your own ROA for 10.0.0.0/16 and your customer's 10.0.5.0/24, NotFound a moment ago, turns Invalid under it. So every lost VRP that shares a route with an asserted one is asserted as well. In the lab table below, the line "only AS64500's own ROA" shows what happens without this.
* **It asserts the ROAs for AS 0 that were there before.** Holders sign them to close addresses they do not announce.
* **It filters new VRPs for AS 0** over your prefixes.
* **It lists, and leaves in place, new ROAs for other routable networks** over your prefixes. One may be a hijacker's and one your customer's from this morning; you can tell, a program cannot. Your own routes are Valid either way.

Made for one network (`-asn`), the file brings back all routes of that network, and of others what has to come with them; the rest stays as the failure left it. Made for everyone under a registry (without `-asn`), it puts every route back into the state it had before. Both were run for all five registries in all three modes, on the state of 2026-12-21.

The program counts the routes that the file leaves worse off than the failure did. In all runs here that number is 0, and a test checks it over every route of a small address space, for hundreds of random states and events.

It works in each network that loads it. Your own routers need the file for the whole registry: it is what they reject that counts there. The file for your network is for those who hear your routes, an upstream, a peer or an exchange, and `proof.json` lets them check it first: with the log entry of the day it proves that each assertion was in the state. [RFC 8416](https://www.rfc-editor.org/rfc/rfc8416) section 6 asks exactly this of everyone who uses such a file, to "ensure the authenticity and integrity", and leaves the means open.

An assertion stands until you take it out. When the registry publishes your ROAs again, unload the file.

## Measured

**Routers.** VRPs from before, after, and after with the file in three StayRTR servers; one BIRD 2 connected to all of them over RTR; AS3333, 8 routes, state of 2026-12-21 (`lab/router.sh`):

| | before | after | with the file |
|---|---|---|---|
| `expire` | Valid 8 | NotFound 8 | Valid 8 |
| `revoke` | Valid 8 | NotFound 8 | Valid 8 |
| `as0` | Valid 8 | Invalid 8 | Valid 8 |

All 72 verdicts are those of the simulation.

**The live RPKI.** Routinator 0.16.2 on 22 December 2026, starting from an empty cache, the same 8 routes (`lab/routinator.sh`): Valid 8 with the five trust anchors, NotFound 8 without the RIPE NCC's, Valid 8 without it and with the file.

**Real certificates.** A trust anchor of our own under Krill 0.16.2, judged by Routinator 0.16.2 (`lab/krill.sh`). The member holds 10.0.0.0/16 and 10.2.0.0/16, with one ROA for its own route and one for its customer AS64501; it announces 10.2.0.0/16 without a ROA.

| | 10.0.0.0/16 AS64500 | 10.0.5.0/24 AS64501 | 10.2.0.0/16 AS64500 |
|---|---|---|---|
| Everything in place | Valid | Valid | NotFound |
| ROAs for AS 0, certificate stands | Valid | Valid | Invalid |
| with the file | Valid | Valid | NotFound |
| ROAs for AS 0, certificate revoked | Invalid | Invalid | Invalid |
| with the file | Valid | Valid | NotFound |
| with only AS64500's own ROA | Valid | **Invalid** | NotFound |
| Certificate revoked | NotFound | NotFound | NotFound |
| with the file | Valid | Valid | NotFound |
| Revoked, under someone's ROA for 10.0.0.0/8 | Invalid | Invalid | Invalid |
| with the file | Valid | Valid | Invalid (the new ROA is listed) |
| Trust anchor gone | NotFound | NotFound | NotFound |
| with the file | Valid | Valid | NotFound |

**The way down.** The times come from the expiry that rpki-client gives with each VRP. To check them, rpki-client validated the same repositories again as if it were 6, 12, 18, 24 and 48 hours later. Each time it had dropped exactly those of the 1,049,628 VRPs that were predicted to go. At 18 and 24 hours it held two more, whose certificates had not begun when the day was taken.
