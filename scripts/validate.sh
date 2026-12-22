#!/bin/bash
# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
#
# The VRPs of now, from a validator of your own: rpki-client over the five
# registries' trust anchors. Keep the cache from day to day. While a repository is
# out of reach the validator then goes on with the objects it last verified.
#
#   scripts/validate.sh cache in/vrps.json
set -euo pipefail

mkdir -p "$1" "$(dirname "$2")"
cache=$(cd "$1" && pwd)
client=${RPKI_CLIENT:-rpki/rpki-client:9.9}
work=$(mktemp -d "${LAB_DIR:-/tmp}/rcp-validate.XXXXXX")
chmod a+rwx "$work"

# Twice: the second run gets what a slow repository did not deliver in the first.
docker run --rm ${DOCKER_OPTS:-} -v "$cache:/cache" -v "$work:/out" --entrypoint sh "$client" -c '
  chown -R rpki-client /cache /out
  for run in 1 2; do rpki-client -j -d /cache /out || exit; done
  chmod -R a+rwX /cache /out'
cp "$work/json" "$2"
grep -E '"(buildtime|elapsedtime|failedmanifests|uniquevrps|ccr_vrps_hash)"' "$2"
