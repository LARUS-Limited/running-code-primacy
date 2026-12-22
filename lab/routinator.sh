#!/bin/bash
# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
#
# The live RPKI in your own Routinator: judge the routes of a simulation with all
# five trust anchors, then without one of them, then without it and with the
# recovery file. Nothing outside this machine changes.
#
#   runningcode continuity simulate -rir ripencc -mode expire -asn 3333 -out out
#   mkdir -m 777 cache && docker run --rm -v "$PWD/cache:/cache" nlnetlabs/routinator:v0.16.2 -r /cache update   # once
#   lab/routinator.sh cache ripe out
set -Eeuo pipefail

cache=$(cd "$1" && pwd)
gone=$2
out=$(cd "$3" && pwd)
grep -q ', expire: ' "$out/report.txt" || { echo "$3 has to come from a simulation with -mode expire: this takes a trust anchor away"; exit 1; }
routinator=${ROUTINATOR:-nlnetlabs/routinator:v0.16.2}
opts=${DOCKER_OPTS:-}
work=$(mktemp -d "${LAB_DIR:-/tmp}/rcp-routinator.XXXXXX")
chmod a+rx "$work"
trap 'tail -3 "$work/routinator.log"; echo "files: $work"' ERR

kept=()
for t in afrinic apnic arin lacnic ripe; do
  [ "$t" = "$gone" ] || kept+=(--tal "$t")
done
[ ${#kept[@]} -eq 8 ] || { echo "the second argument is one of: afrinic apnic arin lacnic ripe"; exit 1; }

tail -n +2 "$out/routes.csv" | awk -F, '{print $1 " => " substr($2, 3)}' > "$work/routes"
cp "$out/slurm.json" "$work/"
chmod a+r "$work"/*

judge() { # name, column of routes.csv, Routinator's options
  local name=$1 column=$2
  shift 2
  # --dirty-repository: Routinator must not clear the missing registry out of the cache
  docker run --rm $opts -v "$cache:/cache" -v "$work:/work:ro" "$routinator" -r /cache --dirty-repository "$@" validate -n -i /work/routes 2>>"$work/routinator.log" |
    sed -E 's/.*: *//; s/^not-found/NotFound/; s/^valid/Valid/; s/^invalid/Invalid/' > "$work/$name"
  tail -n +2 "$out/routes.csv" | cut -d, -f"$column" > "$work/$name.expected"
  printf '%-28s Valid %-4s NotFound %-4s Invalid %-4s' "$name" "$(grep -c '^Valid' "$work/$name" || true)" \
    "$(grep -c '^NotFound' "$work/$name" || true)" "$(grep -c '^Invalid' "$work/$name" || true)"
  if cmp -s "$work/$name" "$work/$name.expected"; then echo " as simulated"; else echo " DIFFERS from the simulation"; fi
}

judge all-five 3
judge without-$gone 4 --no-rir-tals "${kept[@]}"
judge without-$gone-with-slurm 5 --no-rir-tals "${kept[@]}" --exceptions /work/slurm.json
echo "files: $work"
