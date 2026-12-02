#!/usr/bin/env bash
set -uo pipefail
TAG=${SURICATA_TAG:-7.0.17}
IMG="jasonish/suricata:$TAG"
mkdir -p suricata-lib suricata-log

docker run --rm -e TZ=UTC \
  -v "$PWD":/work -w /work \
  -v "$PWD/suricata-lib":/var/lib/suricata \
  -v "$PWD/suricata-log":/var/log/suricata \
  --entrypoint "${ENTRY:-suricata}" "$IMG" "$@"
rc=$?

docker run --rm -v "$PWD":/work -v "$PWD/suricata-lib":/var/lib/suricata \
  --entrypoint chown "$IMG" -R "$(id -u):$(id -g)" /work /var/lib/suricata
exit $rc
