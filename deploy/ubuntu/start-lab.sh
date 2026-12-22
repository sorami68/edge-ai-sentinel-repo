#!/usr/bin/env bash
# Start the RAN and the devices inside netns "ran": gNB, 24 camera UEs, 3 robot UEs, camera + robot apps.
#   sudo ./start-lab.sh [--permissive]     (--permissive = legacy robot firmware for the S2 drill)
#   sudo ./start-lab.sh --stop
set -euo pipefail
DST=/opt/edge-sentinel; U=/opt/UERANSIM/build; C=/etc/edge-sentinel/ueransim; LOG=/var/log/edge-sentinel
PY=$DST/.venv/bin/python
cd $DST
mkdir -p $LOG
if [[ "${1:-}" == "--stop" ]]; then
  pkill -f 'nr-gnb|nr-ue|camera_sim|robot_node' || true; exit 0
fi
PERM=""; [[ "${1:-}" == "--permissive" ]] && PERM="--permissive"
RUN="ip netns exec ran"
$RUN nohup $U/nr-gnb -c $C/gnb.yaml > $LOG/gnb.log 2>&1 &
sleep 2
$RUN nohup $U/nr-ue -c $C/ue-cams.yaml -n 24 > $LOG/ue-cams.log 2>&1 &
$RUN nohup $U/nr-ue -c $C/ue-robots.yaml -n 3 > $LOG/ue-robots.log 2>&1 &
echo "waiting for 27 PDU sessions..."
for i in $(seq 1 60); do
  n=$($RUN ip -o -4 addr show | grep -c uesimtun || true)
  [[ $n -ge 27 ]] && break; sleep 1
done
$RUN ip -o -4 addr show | grep uesimtun | awk '{print $2, $4}'
mkdir -p /etc/sentinel; [[ -f /etc/sentinel/cell.key ]] || openssl rand -hex 32 > /etc/sentinel/cell.key
chown root:sentinel /etc/sentinel /etc/sentinel/cell.key; chmod 770 /etc/sentinel; chmod 660 /etc/sentinel/cell.key
cp /etc/sentinel/cell.key $DST/var/cell.key 2>/dev/null || true
for n in $(seq 1 24); do
  ip=10.45.0.$((10 + n))
  $RUN nohup $PY -m apps.camera.camera_sim --name camera-$n --bind-ip $ip --url http://10.30.0.10:8080 --fps 2 \
    > $LOG/camera-$n.log 2>&1 &
done
for r in "AMR-1 10.60.8.5" "AMR-2 10.60.8.2" "AGV-3 10.60.8.3"; do
  set -- $r
  $RUN nohup $PY -m apps.amr.robot_node --name $1 --bind-ip $2 --fleet 10.30.0.20 --key-file /etc/sentinel/cell.key $PERM \
    > $LOG/$1.log 2>&1 &
done
cd $DST
echo "lab running: console http://127.0.0.1:8443 · logs $LOG"
