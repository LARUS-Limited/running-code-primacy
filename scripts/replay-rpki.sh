#!/bin/bash
# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
#
# Makes the vrps.json of a sample day again, from the certificates and ROAs
# themselves. The RIPE NCC archives what its validator downloads from all five
# registries once a day; rpki-client validates that archive offline, at the time
# the archive was made. About 1 GB to download and 6 GB of disk.
#
#   scripts/replay-rpki.sh 2026-12-21 1797831086 replay
#
# The second argument is the time of validation in seconds: vrps-at in the log
# entry (1797744539 for 2026-12-20). rpki-client prints ccr_vrps_hash; it has to be
# the ccr-vrps of the entry.
set -euo pipefail

date=$1 at=$2
mkdir -p "$3" && dir=$(cd "$3" && pwd)
client=${RPKI_CLIENT:-rpki/rpki-client:9.9}
opts=${DOCKER_OPTS:-}
mkdir -p "$dir/cache" "$dir/out" "$dir/archive"

lay() { # the archive's name of the trust anchor, rpki-client's name of it
  local day=${date//-//} from
  from=$dir/archive/$1.tal/$day/out
  curl -fsSL --retry 3 "https://ftp.ripe.net/rpki/$1.tal/$day/repo.tar.xz" | xz -dc | tar -xf - -C "$dir/archive"
  for host in "$from"/rta/validated/*/*/; do cp -R "$host" "$dir/cache/"; done
  mkdir -p "$dir/cache/ta/$2"
  cp "$(find "$from/ta" -name '*.cer' | sort | head -1)" "$dir/cache/ta/$2/$(docker run --rm --entrypoint cat "$client" "/etc/tals/$2.tal" | grep -m1 -oE '[^/]+\.cer')"
}
for t in afrinic:afrinic apnic:apnic arin:arin lacnic:lacnic ripencc:ripe; do
  lay "${t%:*}" "${t#*:}" &
  jobs+=($!)
done
for j in "${jobs[@]}"; do wait "$j"; done

docker run --rm $opts --network none -v "$dir/cache:/cache" -v "$dir/out:/out" --entrypoint sh "$client" -c "
  chown -R rpki-client /cache /out
  rpki-client -n -P $at -j -d /cache $(printf -- '-t /etc/tals/%s.tal ' afrinic apnic arin lacnic ripe) /out"
grep -m1 ccr_vrps_hash "$dir/out/json"
echo "$dir/out/json is the day's vrps.json"
