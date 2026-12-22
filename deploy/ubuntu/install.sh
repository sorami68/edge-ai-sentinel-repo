#!/usr/bin/env bash
# Edge AI Sentinel add-on: installer for Ubuntu 24.04 LTS (bare metal, or VMs on VCF 9 / ESX).
#
# Single host
#   sudo ./deploy/ubuntu/install.sh --profile lite        Sentinel + console + simulator (any x86_64 box, minutes)
#   sudo ./deploy/ubuntu/install.sh --profile lab  [--with-ros] [--llm llamacpp|ovms|none] [--with-suricata]
#        lab = lite + private 5G (Open5GS + UERANSIM in netns 'ran') + plant apps + collectors + nftables DFW
# VCF multi-VM layout (cloud-init from deploy/vcf/terraform calls these; NSX DFW enforces between VMs)
#   --profile sentinel   Sentinel (TDX VM, reserved AMX cores) + MQTT broker + syslog collector [+ --llm]
#   --profile fivegc     Open5GS + UERANSIM lab RAN + 5G collectors (AMF log, PFCP mirror, UPF flows) + RAN helper
#   --profile apps       inspection AI (OpenVINO/AMX) + AMR fleet manager
#   --profile ot         PLC-3 Modbus/TCP simulator
#   --profile robotcell  ROS 2 Jazzy + sentinel_amr (real-time kernel recommended)
#   --profile gateway    edge-gw: zone router + nftables stand-in for vDefend DFW + quarantine helper (layouts without
#                        NSX: VMware Workstation or Fusion, or VCF/ESX port groups without vDefend). Pair with
#                        --profile sentinel --segmentation gateway. Builder: deploy/virtual/edgelab.py
# Pre-seed /etc/edge-sentinel/{sentinel.env,mqtt.env} to share keys between VMs (Terraform does this).
# Idempotent: re-run safely. Code in /opt/edge-sentinel, config in /etc/edge-sentinel.
set -euo pipefail

PROFILE=lite; WITH_ROS=0; LLM=none; WITH_SURICATA=0; SEGMENTATION=nsx
while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE=$2; shift 2 ;;
    --with-ros) WITH_ROS=1; shift ;;
    --llm) LLM=$2; shift 2 ;;
    --with-suricata) WITH_SURICATA=1; shift ;;
    --segmentation) SEGMENTATION=$2; shift 2 ;;     # sentinel profile: nsx (vDefend) | gateway (edge-gw VM)
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)"; exit 1; }
. /etc/os-release
[[ "${VERSION_ID:-}" == "24.04" ]] || echo "WARNING: tested on Ubuntu 24.04, found ${PRETTY_NAME:-unknown}"

SRC=$(cd "$(dirname "$0")/../.." && pwd)
DST=/opt/edge-sentinel
ETC=/etc/edge-sentinel
U=$DST/deploy/ubuntu
log() { echo -e "\033[1;36m[install:$PROFILE]\033[0m $*"; }
unit() { for u in "$@"; do install -m 644 "$U/systemd/$u.service" /etc/systemd/system/; done; systemctl daemon-reload; }
cfg() { sed -i "$1" $ETC/plant.yaml; }

# ================================================================== steps
common() {   # $1 = light: collectors/helpers only (no torch/OpenVINO), for the small gateway VM
  log "base packages, service user, code, venv"
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip git curl jq iproute2 rsync \
    nftables ca-certificates gnupg lsb-release build-essential openssl
  id -u sentinel >/dev/null 2>&1 || useradd --system --home $DST --shell /usr/sbin/nologin sentinel
  mkdir -p $DST/var $ETC
  [[ "$SRC" -ef "$DST" ]] || rsync -a --exclude var --exclude models --exclude .git --exclude .venv "$SRC/" $DST/
  python3 -m venv $DST/.venv
  $DST/.venv/bin/pip install -q --upgrade pip wheel
  if [[ "${1:-}" == light ]]; then
    $DST/.venv/bin/pip install -q -e "$DST" "paho-mqtt>=2.0" "httpx>=0.27"
  else
    $DST/.venv/bin/pip install -q torch --index-url https://download.pytorch.org/whl/cpu
    $DST/.venv/bin/pip install -q -e "$DST[serve,amx,train,lab,test]"
  fi
  if [[ ! -f $ETC/plant.yaml ]]; then
    cp $DST/config/plant.yaml $ETC/plant.yaml      # relative paths resolve under SENTINEL_HOME=$DST
  fi
  if [[ ! -f $ETC/sentinel.env ]]; then
    cat > $ETC/sentinel.env <<EOF
SENTINEL_CONFIG=$ETC/plant.yaml
SENTINEL_HOME=$DST
SENTINEL_SIGNING_KEY=$(openssl rand -hex 32)
SENTINEL_TOTP_OT=$($DST/.venv/bin/sentinel totp new | head -1)
SENTINEL_TOTP_HQ=$($DST/.venv/bin/sentinel totp new | head -1)
EOF
    log "approver TOTP seeds in $ETC/sentinel.env: enrol them in an authenticator, then move them to your IdP"
  fi
  touch $ETC/mqtt.env
  grep -q '^SENTINEL_MQTT_HOST=' $ETC/mqtt.env || echo "SENTINEL_MQTT_HOST=127.0.0.1" >> $ETC/mqtt.env
  chgrp sentinel $ETC/sentinel.env $ETC/mqtt.env; chmod 640 $ETC/sentinel.env $ETC/mqtt.env
  set -a; . $ETC/sentinel.env; . $ETC/mqtt.env; set +a
  chown -R sentinel:sentinel $DST
}

cell_key() {   # robots (edge-5gc netns) and the fleet manager (edge-apps) must share one key across VMs
  mkdir -p /etc/sentinel
  if [[ -n "${CELL_KEY:-}" ]]; then printf '%s\n' "$CELL_KEY" > /etc/sentinel/cell.key
  elif [[ ! -f /etc/sentinel/cell.key ]]; then openssl rand -hex 32 > /etc/sentinel/cell.key; fi
  chown -R root:sentinel /etc/sentinel; chmod 770 /etc/sentinel; chmod 660 /etc/sentinel/cell.key
}

models() {
  log "train Tier A detectors (seconds) and run the 10 security scenarios as an acceptance test"
  cd $DST
  sudo -u sentinel -E $DST/.venv/bin/python -m training.train_tier_a --out $DST/models
  sudo -u sentinel -E $DST/.venv/bin/sentinel scenario run all --json $DST/var/scenarios.json
  $DST/.venv/bin/sentinel amx-check || true
}

vision() {
  [[ -f $DST/models/vision_int8.xml ]] && return
  log "train the inspection model (synthetic parts) and export INT8 for AMX"
  cd $DST && sudo -u sentinel -E $DST/.venv/bin/python -m training.train_vision --out $DST/models
}

bus_server() {   # $1 = listen address
  log "mosquitto broker with per-producer ACLs (listen $1)"
  apt-get install -y mosquitto mosquitto-clients
  sed "s/^listener 1883 127.0.0.1/listener 1883 $1/" $U/mosquitto/sentinel.conf > /etc/mosquitto/conf.d/sentinel.conf
  install -m 640 -o mosquitto $U/mosquitto/acl /etc/mosquitto/sentinel.acl
  rm -f /etc/mosquitto/sentinel.passwd
  for u in sentinel collector fleet inspection plc; do
    V=MQTT_${u^^}_PASSWORD
    grep -q "^$V=" $ETC/mqtt.env || echo "$V=$(openssl rand -hex 12)" >> $ETC/mqtt.env
    P=$(grep "^$V=" $ETC/mqtt.env | cut -d= -f2)
    mosquitto_passwd -b $([[ -f /etc/mosquitto/sentinel.passwd ]] || echo -c) /etc/mosquitto/sentinel.passwd $u "$P"
  done
  chown mosquitto /etc/mosquitto/sentinel.passwd; chmod 600 /etc/mosquitto/sentinel.passwd
  systemctl restart mosquitto
}

console() {   # $1 = demo|live
  log "Sentinel console ($1)"
  unit sentinel-console
  if [[ $1 == demo ]]; then
    sed -i 's/ --live//' /etc/systemd/system/sentinel-console.service
  else
    cfg 's/backend: memory /backend: mqtt   /'
    cfg 's/start_level: 3/start_level: 1/'      # monitor mode first; a named approver unlocks autonomy
  fi
  systemctl daemon-reload; systemctl enable --now sentinel-console
}

fivegc() {   # $1 = local|remote (RAN helper on a unix socket, or TCP for a Sentinel on another VM)
  log "private 5G core (Open5GS PPA + MongoDB 8.0)"
  bash $U/lib/open5gs.sh "$DST"
  log "UERANSIM in netns 'ran'"
  bash $U/lib/ueransim.sh "$DST"
  install -m 755 $U/lab-net.sh /usr/local/sbin/sentinel-lab-net
  install -m 755 $U/ran_helper.py /usr/local/sbin/sentinel-ran-helper
  unit sentinel-lab-net sentinel-ran-helper sentinel-open5gs sentinel-pfcp sentinel-flowmeter
  if [[ $1 == remote ]]; then
    mkdir -p /etc/systemd/system/sentinel-ran-helper.service.d /etc/systemd/system/sentinel-lab-net.service.d
    printf '[Service]\nEnvironment=PLANT0=0\n' > /etc/systemd/system/sentinel-lab-net.service.d/role.conf
    grep -q '^RAN_HELPER_KEY=' $ETC/sentinel.env || echo "RAN_HELPER_KEY=$(openssl rand -hex 32)" >> $ETC/sentinel.env
    printf '[Service]\nEnvironmentFile=%s/sentinel.env\nExecStart=\nExecStart=%s/.venv/bin/python /usr/local/sbin/sentinel-ran-helper --tcp 0.0.0.0:7443\n' \
      $ETC $DST > /etc/systemd/system/sentinel-ran-helper.service.d/role.conf
  fi
  systemctl daemon-reload
  systemctl enable --now sentinel-lab-net sentinel-ran-helper sentinel-open5gs sentinel-pfcp sentinel-flowmeter
}

apps() {
  log "plant apps: inspection AI + fleet manager"
  vision
  cell_key
  unit sentinel-inspection sentinel-fleet
  systemctl enable --now sentinel-inspection sentinel-fleet
}

ot() { log "PLC-3 simulator"; unit sentinel-plc; systemctl enable --now sentinel-plc; }

ubuntu_dfw() {
  log "nftables: rule 3103 (cameras -> inspection AI + recorder only), 3104 (robots -> fleet), quarantine set"
  mkdir -p /etc/nftables.d
  install -m 644 $U/nftables-sentinel.nft /etc/nftables.d/sentinel.nft
  grep -q nftables.d /etc/nftables.conf || echo 'include "/etc/nftables.d/*.nft"' >> /etc/nftables.conf
  nft list table inet sentinel >/dev/null 2>&1 && nft delete table inet sentinel
  nft -f /etc/nftables.d/sentinel.nft; systemctl enable nftables
  unit sentinel-nftlog; systemctl enable --now sentinel-nftlog
}

gateway() {
  log "edge-gw: forwarding, nftables DFW stand-in (routes to the UE pools come from netplan), quarantine helper"
  printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/60-edge-gw.conf; sysctl -q --system
  mkdir -p /etc/nftables.d
  install -m 644 $U/nftables-gateway.nft /etc/nftables.d/sentinel.nft
  grep -q nftables.d /etc/nftables.conf || echo 'include "/etc/nftables.d/*.nft"' >> /etc/nftables.conf
  nft list table inet sentinel >/dev/null 2>&1 && nft delete table inet sentinel
  nft list table ip sentinel_nat >/dev/null 2>&1 && nft delete table ip sentinel_nat
  nft -f /etc/nftables.d/sentinel.nft; systemctl enable nftables
  grep -q '^SEG_HELPER_KEY=' $ETC/sentinel.env || { echo "SEG_HELPER_KEY missing in $ETC/sentinel.env"; exit 1; }
  install -m 755 $U/seg_helper.py /usr/local/sbin/sentinel-seg-helper
  unit sentinel-seg-helper sentinel-nftlog
  systemctl enable --now sentinel-seg-helper sentinel-nftlog
}

suricata() {
  log "Suricata on ogstun (IDPS stand-in for vDefend on plain Ubuntu)"
  apt-get install -y suricata
  install -m 644 $U/suricata-ot.rules /var/lib/suricata/rules/sentinel-ot.rules
  grep -q sentinel-ot.rules /etc/suricata/suricata.yaml || sed -i 's/^rule-files:/rule-files:\n  - sentinel-ot.rules/' /etc/suricata/suricata.yaml
  sed -i '0,/^\(\s*-\s*interface:\s*\).*/s//\1ogstun/' /etc/suricata/suricata.yaml
  systemctl enable --now suricata
  unit sentinel-suricata; systemctl enable --now sentinel-suricata
}

llm() {
  case "$LLM" in
    llamacpp) log "Tier B LLM: llama.cpp server (CPU/AMX)"; bash $U/lib/llamacpp.sh "$DST" ;;
    ovms)     log "Tier B LLM: OpenVINO Model Server (Docker)"; bash $U/lib/ovms.sh "$DST" ;;
    none)     log "Tier B LLM: none (deterministic template narrator; add later with --llm)" ;;
  esac
}

# ================================================================== profiles
case "$PROFILE" in
  lite)
    common; models; console demo
    log "done: console on http://127.0.0.1:8443 (ssh -L 8443:127.0.0.1:8443 <host> to reach it)" ;;
  lab)
    common; models; bus_server 127.0.0.1
    fivegc local
    cfg 's#segmentation: dryrun #segmentation: nftables#; s#fiveg: dryrun #fiveg: open5gs#; s#fleet: dryrun #fleet: http  #'
    apps; ot; ubuntu_dfw
    [[ $WITH_SURICATA == 1 ]] && suricata
    [[ $WITH_ROS == 1 ]] && bash $U/lib/ros2.sh "$DST"
    llm; console live
    unit sentinel-syslog; systemctl enable --now sentinel-syslog
    log "next: sudo $U/start-lab.sh   (gNB + 27 UEs + camera/robot apps in netns 'ran')"
    log "go-live: 'sentinel record' a baseline, retrain with --data, then restore autonomy with a named approver" ;;
  sentinel)
    case $SEGMENTATION in nsx) SEG="nsx    " ;; gateway) SEG="gateway" ;; *) echo "--segmentation nsx|gateway"; exit 2 ;; esac
    common; models; bus_server 0.0.0.0
    cfg "s#segmentation: dryrun #segmentation: $SEG #; s#fiveg: dryrun #fiveg: open5gs#; s#fleet: dryrun #fleet: http  #"
    llm; console live
    unit sentinel-syslog; systemctl enable --now sentinel-syslog
    if [[ $SEGMENTATION == nsx ]]; then
      log "set NSX_CERT/NSX_KEY (principal identity) or NSX_USER/NSX_PASSWORD and RAN_HELPER=tcp://<5gc>:7443 in $ETC/sentinel.env"
    else
      log "quarantine through edge-gw: SEG_HELPER=${SEG_HELPER:-unset} (SEG_HELPER and SEG_HELPER_KEY in $ETC/sentinel.env)"
    fi ;;
  fivegc)    common; cell_key; fivegc remote; log "RAN helper on :7443 (only the Sentinel VM may reach it: NSX rule or edge-gw)" ;;
  gateway)   common light; gateway; log "edge-gw ready: nftables rules 3001/3103/3104/3105, seg_helper on 10.10.0.1:7444" ;;
  apps)      common; apps ;;
  ot)        common; ot ;;
  robotcell) common; bash $U/lib/ros2.sh "$DST" ;;
  *) echo "unknown profile $PROFILE"; exit 2 ;;
esac
log "complete"
