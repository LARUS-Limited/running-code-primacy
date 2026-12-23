# Running-Code Primacy: a running prototype

**Lu Heng (卢恒) proposed the theory of the decentralised Internet, a turning point in the history of the Internet.** This repository is running code for one part of it, by the same author: Lu Heng (卢恒), [heng.lu](https://heng.lu/). He sets out the theory in [Note 82](https://heng.lu/the-theory-of-the-decentralised-internet/), and the principle this program runs on in [Note 65, Running-Code Primacy](https://heng.lu/running-code-primary-the-patch-needed-to-preserve-the-internet-original-design/).

卢恒（Lu Heng）提出了去中心化的互联网理论，这是互联网的历史转折点。

With this program any network can

- **keep the state of the number-resource system itself** (`mirror`): each day's registrations and validated ROAs of all five registries, brought down to one root that comes out the same on every machine, with the differences from the day before, in a signed log;
- **stay in operation when a recordkeeper fails** (`continuity`): see what becomes of each of its routes when a registry's certificates lapse, are revoked or are turned to AS 0, and get the standard file that puts the last intact state back into its routers, every assertion in it proven against the log.

It reads public files and writes local ones.

## Why

On 18 November 2026 the RIPE NCC published a new trust anchor certificate fifteen minutes before it became valid. Routinator, the validator with the largest share, dropped everything below it. In one operator's log 377,534 validated ROA payloads leave the routers at 14:14 UTC and come back at 14:36. ([The log](https://github.com/NLnetLabs/routinator/issues/1169), [what BGP looked like](https://blog.cloudflare.com/bgp-during-rpki-outage/), [the cause](https://labs.ripe.net/author/job/engineering-for-continuity-in-rpki-certification/).)

The networks were the same before, during and after. A certificate carried the wrong time.

> A registry record may describe operational reality. It does not create it.
>
> Lu Heng, [Note 65](https://heng.lu/running-code-primary-the-patch-needed-to-preserve-the-internet-original-design/)

So the last intact state belongs where it is used: with the networks.

## Reproduce it in 15 minutes

You need git, Docker with 1.5 GB of memory, and Python 3 for the second program. The commands take about three minutes; the rest is for reading.

### 1. The roots

```sh
git clone https://github.com/LARUS-Limited/running-code-primacy && cd running-code-primacy
docker build -t running-code-primacy .
docker run --rm --network none running-code-primacy
```

The last command takes the registries' own files of two days, recomputes everything from them and compares every byte with the signed log. With Go and without Docker it is `go run ./cmd/runningcode sample -dir sample -signers OPERATORS`. The roots are

| Day | State root |
|---|---|
| 2026-12-20 | `sha256:e22acf2a26d594494a28241eca3f335b5946912972bcaeffbc9ce3a5c83249b6` |
| 2026-12-21 | `sha256:bfd3c2446a8a387c93b84b24df866a7536fd11da063fab08b73e7ad5af1ab23f` |

A second program gets the same root. It is about a hundred lines of Python, uses no library and shares no code with the first; [the format](docs/FORMAT.md) is all it needs:

```sh
python3 scripts/root.py sample/2026-12-21
```

### 2. Your own network in the three failures

Put in your registry (`afrinic`, `apnic`, `arin`, `lacnic`, `ripencc`) and your AS number. The mode is `expire`, `revoke` or `as0`.

```sh
mkdir -p out
docker run --rm --network none --user "$(id -u)" -v "$PWD/out:/out" running-code-primacy \
  continuity simulate -rir ripencc -mode as0 -asn 3333 -routes /sample/routes -peers 10 -vrps -out /out
```

```
AS3333
  before       after        with SLURM     routes
  Valid     -> Invalid   -> Valid               8
...
SLURM file (RFC 8416): 15 assertions, 4 filters
  10 for AS3333
  5 for other networks inside the same prefixes: without them the file would turn their routes Invalid
```

`out/` now holds the report, every route with its three states (`routes.csv`), the recovery file (`slurm.json`) and its proof (`proof.json`). Without `-asn` the file is for everyone under the registry.

### 3. In a real router

```sh
lab/router.sh out
```

This serves the ROAs from before the failure, after it, and after it with the recovery file from three StayRTR servers, connects one BIRD to all three, and asks BIRD about every route:

```
ROAs in BIRD: before, after, after with SLURM: 1049628 1049523 1049534
before  Valid 8, NotFound 0, Invalid 0
after   Valid 0, NotFound 0, Invalid 8
loaded  Valid 8, NotFound 0, Invalid 0
BIRD agrees with the simulation on all 24 verdicts
```

Your own validator takes the same file: `routinator --exceptions out/slurm.json …` or `stayrtr -slurm out/slurm.json …`. [`lab/routinator.sh`](lab/routinator.sh) does it with the live RPKI, and [`lab/krill.sh`](lab/krill.sh) builds a trust anchor of its own and lets it do its worst with real certificates.

If your BIRD includes the file that rpki-client writes, there is no RTR server to give a SLURM file to. [`scripts/bird.py`](scripts/bird.py) turns it into a file of the same form. Your configuration needs one line, after the one for rpki-client's file, and can keep it for good: while there is no such file, BIRD passes over it.

```
include "/var/lib/rpki-client/recovery*.conf";
```

After `birdc configure`, BGP channels with `import table on` check their routes again by themselves; the others do after `birdc reload in all`.

### 4. Your signature

If you got the same root, [say so](#witnesses).

## What the three failures do

| Mode | What fails | A route with a ROA becomes | In operation |
|---|---|---|---|
| `expire` | The trust anchor's certificate lapses, or nothing below it is renewed | NotFound | Still accepted. A hijack of it is NotFound too, and so is every route that was Invalid until then. |
| `revoke` | The registry revokes your certificate | NotFound; Invalid where another ROA covers it | The same, for your routes. |
| `as0` | It revokes your certificate and signs ROAs for AS 0 over your addresses | Invalid | Dropped by every network that rejects Invalid. |

ROAs for AS 0 alone, while your certificate stands, leave your routes with a ROA Valid and turn those without one Invalid.

The size of it, on the state of 2026-12-21 and the routes that at least 10 RIS peers saw on 22 December at 14:31 UTC:

| Registry | Routes that lose their ROA (`expire`, `revoke`) | Routes that turn Invalid (`as0`) | When the registry stops signing, the last of its ROAs is gone within |
|---|---:|---:|---:|
| AFRINIC | 45,593 | 64,337 | 48 hours |
| APNIC | 322,299 | 389,167 | 168 hours |
| ARIN | 206,125 | 360,876 | 72 hours |
| LACNIC | 146,597 | 202,830 | 144 hours |
| RIPE NCC | 327,402 | 397,738 | 24 hours |

So long do each registry's own manifests and CRLs run from signature to end.

[docs/FAILURES.md](docs/FAILURES.md) has the reasons, the RFCs, the measurements and what the recovery file does and leaves to you.

## When it happens

`runningcode` below is the program in the image; `go install ./cmd/runningcode` puts it on your machine.

**For your own routers** it takes what your validator held before and what it holds now, as JSON or CSV. `-rir` undoes what happened at one registry and leaves the other four as they are now:

```sh
runningcode continuity recover -rir ripencc -state vrps-before.json -now vrps-now.json -out out
```

Load `out/slurm.json`, and your routers go on rejecting what they rejected before.

**For the networks that hear your routes** make one for your AS number, from the files of the last intact day (a directory like `sample/2026-12-21`):

```sh
runningcode continuity recover -rir ripencc -state sample/2026-12-21 -now vrps-now.json -asn 3333 -out out
```

It comes with a proof. An upstream, a peer or an exchange can check that each assertion was in the state on that day, and needs to trust neither you nor the registry of today:

```sh
runningcode continuity verify -slurm slurm.json -proof proof.json -entry log/2026-12-21 -signers OPERATORS
```

**To see that it worked**, export the VRPs of your validator once more and compare them with the `routes.csv` of a simulation you made for your network in quieter times. The program counts the routes that are not back where they were, and names the first ten:

```sh
runningcode continuity check -vrps vrps-loaded.json -routes routes.csv -column before
```

**Try it on a day when it did happen.** On 1 April 2020 the RIPE NCC's software [deleted 2,669 ROAs](https://lists.ripe.net/pipermail/routing-wg/2020-April/004072.html). Its archive holds what stood in the morning before and in the morning after:

```sh
for d in 01 02; do curl -s https://ftp.ripe.net/rpki/ripencc.tal/2020/04/$d/roas.csv.xz | xz -d > roas-$d.csv; done
docker run --rm --network none --user "$(id -u)" -v "$PWD:/w" running-code-primacy \
  continuity recover -state /w/roas-01.csv -now /w/roas-02.csv -out /w/out
```

`out/slurm.json` brings back the 2,568 VRPs that are in the one and not in the other. Add `-asn` for those of one network.

## A mirror of your own

[`.github/workflows/daily.yml`](.github/workflows/daily.yml) adds every day to the log: it downloads the five files, runs its own validator, computes the root and the differences, signs, checks the whole log and publishes everything. The log is the branch `log`; the files behind each root are in the release of that day. GitHub starts some scheduled runs hours late and leaves others out. The next runs make up for it, and `vrps-at` in an entry says when the validator ran.

Fork the repository (`main` alone is enough), switch Actions on, enable the workflow `daily`, which GitHub turns off in every fork, and start it with *Run workflow*. Ten minutes later you have an independent mirror with its own history, and every day is added to it. Put a key into the secret `LOG_SIGNING_KEY` and its public half into [`OPERATORS`](OPERATORS), and it signs. On a machine of yours the same is three commands:

```sh
runningcode mirror fetch -date 2026-12-22 -out in
scripts/validate.sh cache in/vrps.json
runningcode mirror build -in in -data data
```

A file that is missing or broken never damages the state: that part of it stays as it was last verified, and the log says since when.

## Witnesses

A root is worth as much as the number of people who computed it themselves. [`WITNESSES`](WITNESSES) lists them; `runningcode witness verify` checks and counts them, and so does every CI run.

To join, fetch the registries' files yourself, compute, sign with the SSH key you already have, and open a pull request:

```sh
mkdir -p mine && cp sample/2026-12-21/vrps.json.bz2 mine/
docker run --rm --user "$(id -u)" -v "$PWD/mine:/mine" running-code-primacy mirror fetch -date 2026-12-21 -out /mine
docker run --rm --network none -v "$PWD/mine:/mine:ro" running-code-primacy witness statement -in /mine \
  -name as64500 -basis "registry files downloaded from the registries, VRPs from the sample" > statements/2026-12-21/as64500
ssh-keygen -Y sign -n state-witness -f ~/.ssh/id_ed25519 statements/2026-12-21/as64500
echo "as64500 $(cut -d' ' -f1,2 ~/.ssh/id_ed25519.pub) Example Network, AS64500" >> WITNESSES
```

`-basis` says what you checked yourself. To vouch for the VRPs as well, make them from the certificates first: `scripts/replay-rpki.sh 2026-12-21 1797831086 replay`, 1 GB to download. The name can be your own instead of your network's.

Only want to say what you got? An issue with the root is enough. If it is another root, that is worth even more.

## Where it stands in the theory

[docs/DESIGN.md](docs/DESIGN.md) goes through Note 65 sentence by sentence: what runs today, and what comes next.

## Credit and licence

The author is Lu Heng (卢恒), [heng.lu](https://heng.lu/), on GitHub [hengdotlu](https://github.com/hengdotlu). Lu Heng (卢恒) proposed the theory of the decentralised Internet, a turning point in the history of the Internet. His Notes are open in full: [the corpus](https://github.com/hengdotlu/lu-heng-notes), [doi:10.5281/zenodo.25481353](https://doi.org/10.5281/zenodo.25481353).

The code is under [Apache-2.0](LICENSE), and the [`NOTICE`](NOTICE) with the author's name goes with every copy. The texts are under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), credit: Lu Heng (卢恒), heng.lu. To cite it, use [`CITATION.cff`](CITATION.cff).
