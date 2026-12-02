#!/usr/bin/env bash
set -euo pipefail
P=${1:-lr5_v15.pcap}
ATT="ip.addr==10.55.58.164 || arp.src.proto_ipv4==10.55.58.164"
for s in 12.226.8.50 42.236.232.101 54.55.246.134 63.55.156.159 68.79.103.64 \
         106.255.39.88 120.53.67.42 123.218.192.186 125.143.80.2 150.180.133.105; do
  ATT="$ATT || ip.addr==$s"
done
tshark -r "$P" -Y "!($ATT)" -w legit_only.pcap
capinfos -c legit_only.pcap
