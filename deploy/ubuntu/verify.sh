#!/usr/bin/env bash
# Post-install verification on an Ubuntu host or VM.   sudo ./verify.sh [lite|lab|sentinel|fivegc|apps|ot|gateway]
# Prints PASS/FAIL per check; exit code = number of failures.
PROFILE=${1:-lite}; DST=/opt/edge-sentinel; ETC=/etc/edge-sentinel; F=0
set -a; [[ -f $ETC/sentinel.env ]] && . $ETC/sentinel.env; [[ -f $ETC/mqtt.env ]] && . $ETC/mqtt.env; set +a
ok()  { echo -e "  [\033[32mPASS\033[0m] $1"; }
bad() { echo -e "  [\033[31mFAIL\033[0m] $1"; F=$((F+1)); }
t()   { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
svc() { t "service $1 active" systemctl is-active --quiet "$1"; }

echo "== common"
t "OS is Ubuntu 24.04"            grep -q 'VERSION_ID="24.04"' /etc/os-release
t "venv + sentinel CLI"           $DST/.venv/bin/sentinel scenario list
case $PROFILE in lite|lab|sentinel) t "signed model manifest present" test -f $DST/models/manifest.json ;; esac
if grep -q amx_tile /proc/cpuinfo; then ok "AMX visible to this VM (amx_tile)"; else echo "  [WARN] no AMX: HW version < 20, EVC mode, or pre-Sapphire Rapids CPU (still works, slower)"; fi

case $PROFILE in
  lite|lab|sentinel)
    echo "== sentinel"
    svc sentinel-console
    t "console /healthz"            curl -fsS http://127.0.0.1:8443/healthz
    t "audit chain verifies"        sudo -u sentinel -E $DST/.venv/bin/sentinel audit verify
    t "10/10 scenarios"             sudo -u sentinel -E $DST/.venv/bin/sentinel scenario run all
    [[ $PROFILE != lite ]] && { svc mosquitto; svc sentinel-syslog
      t "anonymous MQTT refused"    bash -c '! mosquitto_pub -h 127.0.0.1 -t sentinel/ev/dfw -m x 2>/dev/null'
      if grep -q '^SEG_HELPER=' $ETC/sentinel.env 2>/dev/null; then
        t "edge-gw quarantine helper answers (authenticated)" sudo -u sentinel -E $DST/.venv/bin/python -c \
          "from edgesentinel.actuators import GatewaySegmentation as G; r=G({})._call('get','192.0.2.1'); assert 'refused' not in r.get('stderr',''), r"
      fi
      t "producer cannot write another topic (ACL)" bash -c "mosquitto_pub -h 127.0.0.1 -u plc -P \"\$MQTT_PLC_PASSWORD\" -t sentinel/ev/robot -m x; ! timeout 3 mosquitto_sub -h 127.0.0.1 -u sentinel -P \"\$MQTT_SENTINEL_PASSWORD\" -t sentinel/ev/robot -C 1 -W 2 | grep -q x"; } ;;
esac
case $PROFILE in
  lab|fivegc)
    echo "== private 5G"
    for s in open5gs-amfd open5gs-smfd open5gs-upfd mongod sentinel-lab-net sentinel-ran-helper sentinel-open5gs sentinel-pfcp sentinel-flowmeter; do svc $s; done
    t "netns ran exists"            ip netns exec ran true
    t "gNB connected to AMF (NG Setup)" grep -qi "ng setup procedure is successful\|NG Setup" /var/log/edge-sentinel/gnb.log
    n=$(ip netns exec ran ip -o -4 addr show 2>/dev/null | grep -c uesimtun); [[ $n -ge 27 ]] && ok "27 PDU sessions up ($n)" || bad "27 PDU sessions up (found $n; run start-lab.sh)"
    t "camera-7 reaches inspection AI through UPF" ip netns exec ran ping -I 10.45.0.17 -c2 -W2 10.30.0.10
    t "AMR-2 reaches fleet manager through UPF"    ip netns exec ran ping -I 10.60.8.2 -c2 -W2 10.30.0.20 ;;
esac
case $PROFILE in
  lab)
    echo "== plant + DFW stand-in"
    for s in sentinel-inspection sentinel-fleet sentinel-plc sentinel-nftlog; do svc $s; done
    t "nftables quarantine set"     nft list set inet sentinel quarantine4
    t "rule 3103 blocks camera -> PLC gateway" bash -c '! ip netns exec ran timeout 3 bash -c "echo > /dev/tcp/10.20.1.10/502" 2>/dev/null'
    t "inspection AI healthy"       curl -fsS http://10.30.0.10:8080/healthz
    t "fleet manager lists robots"  curl -fsS http://10.30.0.20:8088/robots ;;
  apps) svc sentinel-inspection; svc sentinel-fleet
    t "inspection AI healthy" curl -fsS http://10.30.0.10:8080/healthz ;;
  ot) svc sentinel-plc ;;
  gateway)
    echo "== edge-gw (router + DFW stand-in)"
    t "IPv4 forwarding on"                    grep -qx 1 /proc/sys/net/ipv4/ip_forward
    t "nftables zero-trust table loaded"      nft list chain inet sentinel forward
    t "quarantine set present"                nft list set inet sentinel quarantine4
    t "camera UE pool routed via edge-5gc"    bash -c 'ip route get 10.45.0.17 | grep -q "via 10.10.4.21"'
    t "robot UE pool routed via edge-5gc"     bash -c 'ip route get 10.60.8.2 | grep -q "via 10.10.4.21"'
    svc sentinel-seg-helper; svc sentinel-nftlog
    t "MQTT broker on the Sentinel VM reachable" timeout 3 bash -c "</dev/tcp/${SENTINEL_MQTT_HOST:-10.10.0.21}/1883"
    t "internet egress (NAT on uplink0)"      timeout 5 bash -c "</dev/tcp/archive.ubuntu.com/80" ;;
esac
echo; [[ $F -eq 0 ]] && echo "ALL CHECKS PASSED ($PROFILE)" || echo "$F check(s) failed ($PROFILE)"
exit $F
