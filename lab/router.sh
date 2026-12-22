#!/bin/bash
# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
#
# Asks a real router. Loads the VRPs before an event, after it, and after it with
# the SLURM file into three StayRTR servers, connects one BIRD to all three over
# RTR, and compares BIRD's verdict on every route with the simulation's.
#
#   runningcode continuity simulate ... -vrps -out DIR
#   lab/router.sh DIR
set -euo pipefail

dir=$(cd "${1:?usage: lab/router.sh <directory written by continuity simulate -vrps>}" && pwd)
stayrtr=${STAYRTR:-rpki/stayrtr:0811b64a}
# BIRD 2, because it answers from the ROAs it holds. BIRD 3.1.4 indexes them in the
# background, and for about half a minute after a million ROAs its verdicts are old.
alpine=${ALPINE:-alpine:3.22}
opts=${DOCKER_OPTS:-} # for example --cpu-shares 256 on a machine with other work
lab=rcp-lab-$$

cleanup() {
  docker rm -f $lab-before $lab-after $lab-loaded $lab-bird >/dev/null 2>&1 || true
  docker network rm $lab >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker network create $lab >/dev/null

serve() { # name, VRP file, further options
  local name=$1 file=$2
  shift 2
  docker run -d $opts --name $lab-$name --network $lab -v "$dir:/data:ro" "$stayrtr" \
    -bind :8282 -cache "/data/$file" -checktime=false -metrics.addr "" "$@" >/dev/null
}
serve before vrps-before.json
serve after vrps-after.json
serve loaded vrps-after.json -slurm /data/slurm.json

conf='router id 192.0.2.1; protocol device {}'
for t in before after loaded; do
  conf+=" roa4 table t_${t}4; roa6 table t_${t}6;"
  conf+=" protocol rpki p_$t { roa4 { table t_${t}4; }; roa6 { table t_${t}6; }; remote \"$lab-$t\" port 8282; retry 5; }"
done
docker run -d $opts --name $lab-bird --network $lab "$alpine" sh -c \
  "apk add --no-cache bird2 >/dev/null && mkdir -p /run/bird && echo '$conf' > /etc/bird.conf && exec bird -f -c /etc/bird.conf -s /run/bird/bird.ctl" >/dev/null

birdc() { docker exec -i $lab-bird birdc -r -s /run/bird/bird.ctl "$@"; }
count() { { birdc show route count table "t_${1}4"; birdc show route count table "t_${1}6"; } 2>/dev/null | awk '/ of /{n+=$1} END{print n+0}' || true; }

echo "waiting for BIRD to take the VRPs over RTR"
last=
for _ in $(seq 60); do
  now="$(count before) $(count after) $(count loaded)"
  case " $now " in *" 0 "*) ;; *) [ "$now" = "$last" ] && break ;; esac
  last=$now
  sleep 3
  [ "$(docker inspect -f '{{.State.Running}}' $lab-bird)" = true ] || { docker logs $lab-bird; exit 1; }
done
echo "ROAs in BIRD: before, after, after with SLURM: $now"

verdict() { # table, prefix, origin
  local family=4
  case $2 in *:*) family=6 ;; esac
  echo "eval roa_check(t_$1$family, $2, $3)"
}
wanted=$(mktemp)
asked=$(mktemp)
trap 'cleanup; rm -f "$wanted" "$asked"' EXIT
tail -n +2 "$dir/routes.csv" | while IFS=, read -r prefix origin before after loaded; do
  for pair in before:$before after:$after loaded:$loaded; do
    echo "${pair#*:} ${pair%%:*} $prefix $origin" >> "$wanted"
    verdict "${pair%%:*}" "$prefix" "${origin#AS}" >> "$asked"
  done
done
# BIRD answers (enum ..)0, 1 or 2: not found, valid, invalid.
birdc < "$asked" | grep -oE '\(enum [0-9a-f]+\)[012]|ROA_[A-Z]+' |
  sed -E 's/.*(\)0|UNKNOWN)$/NotFound/; s/.*(\)1|_VALID)$/Valid/; s/.*(\)2|INVALID)$/Invalid/' |
  paste -d' ' - "$wanted" |
  awk '{ n[$3" "$1]++; if ($1 != $2) { bad++; print "BIRD says " $1 ", the simulation " $2 ": " $3, $4, $5 } }
       END { split("before after loaded", t, " "); split("Valid NotFound Invalid", s, " ")
             for (i = 1; i <= 3; i++) printf "%-7s Valid %d, NotFound %d, Invalid %d\n", t[i], n[t[i]" Valid"], n[t[i]" NotFound"], n[t[i]" Invalid"]
             if (NR == 0) { print "BIRD gave no answers"; exit 1 }
             if (bad) { print bad " verdicts differ"; exit 1 }
             print "BIRD agrees with the simulation on all " NR " verdicts" }'
