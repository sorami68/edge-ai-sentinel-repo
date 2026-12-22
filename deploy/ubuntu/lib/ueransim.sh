#!/usr/bin/env bash
# UERANSIM (https://github.com/aligungr/UERANSIM): gNB + UEs, built from source.
set -euo pipefail
DST=${1:-/opt/edge-sentinel}
apt-get install -y make gcc g++ libsctp-dev lksctp-tools iproute2 cmake
if [[ ! -x /opt/UERANSIM/build/nr-gnb ]]; then
  git clone --depth 1 https://github.com/aligungr/UERANSIM /opt/UERANSIM
  make -C /opt/UERANSIM -j"$(nproc)"
fi
mkdir -p /etc/edge-sentinel/ueransim
cp "$DST"/deploy/ubuntu/ueransim/*.yaml /etc/edge-sentinel/ueransim/
ln -sf /opt/UERANSIM/build/nr-cli /usr/local/bin/nr-cli
ln -sf /opt/UERANSIM/build/nr-binder /usr/local/bin/nr-binder
