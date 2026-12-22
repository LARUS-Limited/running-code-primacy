#!/bin/bash
# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
#
# A trust anchor of our own, so that a registry can do its worst with real
# certificates. Krill is the registry and its member, Routinator the validator.
#
# The member holds 10.0.0.0/16 and 10.2.0.0/16. It has a ROA for its own route
# (10.0.0.0/16, AS64500) and one for its customer's (10.0.5.0/24, AS64501), and
# announces 10.2.0.0/16 without a ROA. After every step Routinator judges the
# three routes, without and with the SLURM file that "continuity recover" makes.
#
#   RUNNINGCODE=/path/to/runningcode lab/krill.sh
set -euo pipefail

krill=${KRILL:-nlnetlabs/krill:v0.16.2}
routinator=${ROUTINATOR:-nlnetlabs/routinator:v0.16.2}
code=${RUNNINGCODE:?set RUNNINGCODE to the runningcode program}
opts=${DOCKER_OPTS:-}
lab=rcp-krill-$$
work=$(mktemp -d "${LAB_DIR:-/tmp}/rcp-krill.XXXXXX")
trap 'docker rm -f $lab >/dev/null 2>&1; docker network rm $lab >/dev/null 2>&1; echo "files: $work"' EXIT

mkdir -p "$work"/{krill/ssl,conf,xml,tals,cache,out}
cat > "$work/conf/krill.conf" <<'CONF'
storage_uri = "/var/krill/data/"
log_type = "stderr"
log_level = "warn"
admin_token = "lab-only"
ip = "0.0.0.0"
port = 3000
https_mode = "existing"
service_uri = "https://krill.lab:3000/"
bgp_riswhois_enabled = false

[testbed]
rrdp_base_uri = "https://krill.lab:3000/rrdp/"
rsync_jail = "rsync://krill.lab/repo/"
ta_aia = "rsync://krill.lab/ta/ta.cer"
ta_uri = "https://krill.lab:3000/ta/ta.cer"
CONF
printf '10.0.0.0/16 => 64500\n10.0.5.0/24 => 64501\n10.2.0.0/16 => 64500\n' > "$work/out/routes"
printf '10.2.0.0/16 AS64500\n' > "$work/out/announced"
chmod -R a+rwX "$work"

# Routinator takes no CA certificate as a server's, so: a small CA and a server certificate.
docker run --rm -v "$work/krill/ssl:/ssl" -w /ssl --entrypoint sh "$krill" -c '
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=lab CA" -keyout ca.key -out ca.pem &&
  openssl req -newkey rsa:2048 -nodes -subj /CN=krill.lab -keyout key.pem -out server.csr &&
  printf "subjectAltName=DNS:krill.lab,DNS:localhost\nbasicConstraints=CA:FALSE\n" > ext &&
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out cert.pem' 2>/dev/null
docker network create $lab >/dev/null
docker run -d $opts --name $lab --hostname krill.lab --network $lab --network-alias krill.lab \
  -e KRILL_CLI_SERVER=https://localhost:3000/ -e KRILL_CLI_TOKEN=lab-only \
  -v "$work/conf:/conf:ro" -v "$work/krill:/var/krill/data" -v "$work/xml:/xml" \
  --entrypoint krill "$krill" -c /conf/krill.conf >/dev/null
k() { docker exec $lab sh -c "$1"; }
for _ in $(seq 30); do k 'krillc list' 2>/dev/null | grep -q testbed && break; sleep 1; done
k 'krillc add --ca member &&
  krillc repo request --ca member > /xml/publisher.xml &&
  krillc pubserver publishers add --request /xml/publisher.xml > /xml/repository.xml &&
  krillc repo configure --ca member --response /xml/repository.xml &&
  krillc parents request --ca member > /xml/child.xml &&
  krillc children add --ca testbed --child member --ipv4 "10.0.0.0/16, 10.2.0.0/16" --asn AS64500 --request /xml/child.xml > /xml/parent.xml &&
  krillc parents add --ca member --parent testbed --response /xml/parent.xml' >/dev/null
sleep 5
k 'krillc roas update --ca member --add "10.0.0.0/16 => 64500" --add "10.0.5.0/24 => 64501"' >/dev/null
docker run --rm --network $lab -v "$work/tals:/tals" alpine:3.22 wget -q --no-check-certificate -O /tals/lab.tal https://krill.lab:3000/ta/ta.tal

r() { # Routinator with the given arguments
  docker run --rm $opts --network $lab -v "$work:/lab" "$routinator" --no-rir-tals --extra-tals-dir "${tals:-/lab/tals}" -r /lab/cache \
    --rrdp-root-cert /lab/krill/ssl/ca.pem --allow-dubious-hosts --disable-rsync "$@" 2>>"$work/out/routinator.log"
}
verdicts() { r "$@" validate -n -i /lab/out/routes | sed -E 's/.*: *//; s/-?[Nn]ot-?[Ff]ound/NotFound/; s/^valid/Valid/; s/^invalid/Invalid/' | tr '\n' ' '; }
bad=0
row() { # title, the three verdicts Routinator gave, the three it should give
  printf '%-66s %-10s %-10s %-10s' "$1" $2
  if [ "$(echo $2)" = "$3" ]; then echo; else echo " SHOULD BE $3"; bad=1; fi
}

step() { # name, title, what the routes should be, and what with the recovery file
  sleep 6
  r vrps -f json -o "/lab/out/$1.json"
  row "$2" "$(verdicts)" "$3"
  [ -n "${4:-}" ] || return 0
  mkdir -p "$work/out/$1"
  "$code" continuity recover -state "$work/out/intact.json" -now "$work/out/$1.json" -asn 64500 -routes "$work/out/announced" -out "$work/out/$1" >/dev/null
  chmod -R a+rX "$work/out/$1" # the VRP files belong to the user of the container
  row "   with the recovery file" "$(verdicts --exceptions "/lab/out/$1/slurm.json")" "$4"
}

printf '%-66s %-10s %-10s %-10s\n' "" 10.0.0.0/16 10.0.5.0/24 10.2.0.0/16 "" AS64500 AS64501 AS64500
step intact "1. everything in place" "Valid Valid NotFound"
[ $bad = 0 ] || { echo "the lab did not come up, see $work/out/routinator.log"; exit 1; }
k 'krillc roas update --ca testbed --add "10.0.0.0/16 => 0" --add "10.2.0.0/16 => 0"' >/dev/null
step zero "2. the registry issues ROAs for AS 0; the certificate still stands" "Valid Valid Invalid" "Valid Valid NotFound"
k 'krillc children remove --ca testbed --child member' >/dev/null
step both "3. it also revokes the member's certificate" "Invalid Invalid Invalid" "Valid Valid NotFound"
sed -n '/"locallyAdded/q;p' "$work/out/both/slurm.json" > "$work/out/own.json"
echo '  "locallyAddedAssertions": { "prefixAssertions": [ {"asn": 64500, "prefix": "10.0.0.0/16"} ], "bgpsecAssertions": [] } }' >> "$work/out/own.json"
row "   with a file that holds only AS64500's own ROA" "$(verdicts --exceptions /lab/out/own.json)" "Valid Invalid NotFound"
k 'krillc roas update --ca testbed --remove "10.0.0.0/16 => 0" --remove "10.2.0.0/16 => 0"' >/dev/null
step revoked "4. the ROAs for AS 0 are gone, the certificate stays revoked" "NotFound NotFound NotFound" "Valid Valid NotFound"
k 'krillc roas update --ca testbed --add "10.0.0.0/8 => 64510"' >/dev/null
step covered "5. the same, under someone's ROA for all of 10.0.0.0/8" "Invalid Invalid Invalid" "Valid Valid Invalid"
mkdir -p "$work/none" && chmod a+rwX "$work/none"
tals=/lab/none
step gone "6. the trust anchor itself is gone" "NotFound NotFound NotFound" "Valid Valid NotFound"
[ $bad = 0 ] && echo "Routinator gives every verdict as it should be"
exit $bad
