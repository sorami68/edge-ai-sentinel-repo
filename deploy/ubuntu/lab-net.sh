#!/usr/bin/env bash
# Lab plant network on one Ubuntu host (idempotent). Runs at boot via sentinel-lab-net.service.
#   netns "ran"  : UERANSIM gNB + UEs + device apps (cameras, robots) -> traffic really crosses GTP-U and the UPF
#   veth n23     : host 10.10.3.1/24 (AMF N2, UPF N3)  <->  ran 10.10.3.11/24 (gNB)
#   dummy plant0 : service addresses on the host (inspection AI, recorder, fleet manager, MES, OT gateway, PLC-3)
#                  and 10.30.0.66 for the rogue-relay drill
# Downlink to UEs is routed by Open5GS via ogstun (10.45.0.0/16) and ogstun2 (10.60.8.0/24).
set -euo pipefail
ip netns list | grep -qw ran || ip netns add ran
if ! ip link show n23-host >/dev/null 2>&1; then
  ip link add n23-host type veth peer name n23-ran
  ip link set n23-ran netns ran
fi
ip addr replace 10.10.3.1/24 dev n23-host; ip link set n23-host up
ip -n ran addr replace 10.10.3.11/24 dev n23-ran; ip -n ran link set n23-ran up; ip -n ran link set lo up
ip -n ran route replace default via 10.10.3.1
if [[ "${PLANT0:-1}" == "0" ]]; then   # VCF layout: services are real VMs behind NSX, not local addresses
  sysctl -qw net.ipv4.ip_forward=1; echo "[lab-net] ran netns + n23 veth ready (no plant0)"; exit 0
fi
ip link show plant0 >/dev/null 2>&1 || ip link add plant0 type dummy
ip link set plant0 up
for a in 10.30.0.10 10.30.0.11 10.30.0.20 10.30.0.30 10.30.0.66 10.20.1.10 10.20.1.13; do
  ip addr replace $a/32 dev plant0
done
sysctl -qw net.ipv4.ip_forward=1
echo "[lab-net] ran netns + n23 veth + plant0 ready"
