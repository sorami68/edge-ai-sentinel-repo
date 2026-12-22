#!/usr/bin/env bash
# Open5GS 2.7.x from the official PPA (https://open5gs.org/open5gs/docs/guide/01-quickstart/), adapted for the lab:
#   * AMF NGAP and UPF GTP-U on 10.10.3.1 (host side of the RAN veth), PFCP stays on loopback (N4 mirror = lo)
#   * DNN "internet" 10.45.0.0/16 on ogstun (cameras), DNN "robots" 10.60.8.0/24 on ogstun2 (AMRs)
#   * subscribers: 24 cameras + 3 robots with static IPs from config/plant.yaml
set -euo pipefail
DST=${1:-/opt/edge-sentinel}
if ! command -v mongod >/dev/null; then
  curl -fsSL https://www.mongodb.org/static/pgp/server-8.0.asc | gpg --dearmor -o /usr/share/keyrings/mongodb-server-8.0.gpg
  echo "deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg ] https://repo.mongodb.org/apt/ubuntu noble/mongodb-org/8.0 multiverse" \
    > /etc/apt/sources.list.d/mongodb-org-8.0.list
  apt-get update -y && apt-get install -y mongodb-org
fi
systemctl enable --now mongod
if ! dpkg -s open5gs >/dev/null 2>&1; then
  add-apt-repository -y ppa:open5gs/latest
  apt-get update -y && apt-get install -y open5gs
fi
# open5gs-dbctl ships in the source tree, not the .deb
[[ -x /usr/local/bin/open5gs-dbctl ]] || {
  curl -fsSL https://raw.githubusercontent.com/open5gs/open5gs/main/misc/db/open5gs-dbctl -o /usr/local/bin/open5gs-dbctl
  chmod +x /usr/local/bin/open5gs-dbctl; }

# second tun for the robots DNN (Open5GS ships 99-open5gs.netdev for ogstun)
cat > /etc/systemd/network/99-sentinel-ogstun2.netdev <<'N'
[NetDev]
Name=ogstun2
Kind=tun
N
cat > /etc/systemd/network/99-sentinel-ogstun2.network <<'N'
[Match]
Name=ogstun2
[Network]
Address=10.60.8.1/24
ConfigureWithoutCarrier=yes
N
systemctl restart systemd-networkd

"$DST/.venv/bin/python" "$DST/deploy/ubuntu/open5gs_patch.py" --etc /etc/open5gs
systemctl restart open5gs-nrfd open5gs-scpd open5gs-amfd open5gs-smfd open5gs-upfd open5gs-ausfd open5gs-udmd \
  open5gs-udrd open5gs-pcfd open5gs-nssfd open5gs-bsfd 2>/dev/null || systemctl restart 'open5gs-*'

# subscribers (UERANSIM default test credentials; replace for any real SIM)
K=465B5CE8B199B49FAA5F0A2EE238A6BC; OPC=E8ED289DEABDE952733E4DE8D4AB4F4A
"$DST/.venv/bin/python" - "$DST" <<'PY' > /tmp/sentinel-subs.txt
import sys; sys.path.insert(0, sys.argv[1])
from edgesentinel.config import Topology, load_config
t = Topology(load_config(sys.argv[1] + "/config/plant.yaml"))
for d in t.devices.values():
    print(d.imsi, d.ip, "robots" if d.kind == "robot" else "internet")
PY
while read -r IMSI IP APN; do
  open5gs-dbctl remove "$IMSI" >/dev/null 2>&1 || true
  open5gs-dbctl add_ue_with_apn "$IMSI" "$K" "$OPC" "$APN" >/dev/null
  open5gs-dbctl static_ip "$IMSI" "$IP" >/dev/null
done < /tmp/sentinel-subs.txt
echo "[open5gs] $(wc -l < /tmp/sentinel-subs.txt) subscribers provisioned"
