# Deploy on Ubuntu 24.04

Hardware: any x86-64 for `lite`; for `lab`, 8+ cores / 16 GB. AMX needs Xeon 4th gen (Sapphire Rapids) or later
(Xeon 6 in the demo). Check with `sentinel amx-check` or `grep -o 'amx_[a-z0-9]*' /proc/cpuinfo | sort -u`.

## Profile `lite`: Sentinel + simulator

```bash
git clone <this repo> && cd sentinel-addon
sudo deploy/ubuntu/install.sh --profile lite
ssh -L 8443:127.0.0.1:8443 <host>      # then open http://127.0.0.1:8443 and press the demo buttons
```

The installer trains the Tier A models, **runs the 10 security scenarios as an acceptance test** (it stops if any
fails), and starts `sentinel-console` with the simulator.

## Profile `lab`: real private 5G on one host

```bash
sudo deploy/ubuntu/install.sh --profile lab --with-suricata [--with-ros] [--llm ovms|llamacpp]
sudo /opt/edge-sentinel/deploy/ubuntu/start-lab.sh            # gNB + 24 camera UEs + 3 robot UEs + device apps
```

What it builds:

| Piece | Where |
|---|---|
| Open5GS 2.7 (PPA) + MongoDB 8.0 | AMF NGAP and UPF GTP-U on `10.10.3.1`; DNN `internet` 10.45.0.0/16 on `ogstun`, DNN `robots` 10.60.8.0/24 on `ogstun2`; 27 subscribers with static IPs from `plant.yaml` |
| UERANSIM | gNB `10.10.3.11` and UEs in **netns `ran`** (veth `n23-host`/`n23-ran`) so traffic really crosses GTP-U and the UPF, instead of being delivered locally |
| Plant services | dummy `plant0` on the host: inspection AI .10, recorder .11, fleet .20, MES .30, rogue-relay .66 (drill), OT gateway 10.20.1.10, PLC-3 10.20.1.13 |
| DFW stand-in | nftables table `inet sentinel`: rule 3103 (cameras → inspection/recorder only), 3104 (robots → fleet), set `quarantine4`, drops logged as `SENTINEL-DROP rule=…` |
| IDPS stand-in | Suricata on `ogstun` with `suricata-ot.rules` |
| Bus | Mosquitto on 127.0.0.1, password per producer, ACL per topic |
| Collectors | `sentinel-open5gs` (AMF log), `sentinel-pfcp` (PFCP on `lo`: SMF 127.0.0.4 ↔ UPF 127.0.0.7), `sentinel-flowmeter` (ogstun/ogstun2), `sentinel-nftlog`, `sentinel-suricata`, `sentinel-syslog` |
| Actuators | nftables set (service has `CAP_NET_ADMIN` only); **RAN helper** (root, Unix socket, 5 verbs, one IMSI); fleet REST |

The Sentinel starts at **level 1 (MONITOR)** in live mode. Go-live:

```bash
sudo -u sentinel -E sentinel record --seconds 3600          # baseline of the *live* plant (windows.jsonl)
sudo -u sentinel -E python -m training.train_tier_a --data var/windows.jsonl   # retrain + re-sign the manifest
# console → Ladder → restore to AUTONOMOUS (named approver + TOTP, attestation and manifest must pass)
```

The simulator's traffic scale is not your plant's: retraining on recorded windows is required before autonomy.

### Checks

```bash
ip netns exec ran ip -br a | grep uesimtun          # 27 tunnels
ip netns exec ran ping -I 10.45.0.17 -c2 10.30.0.10 # camera-7 → inspection AI through the UPF
journalctl -u sentinel-console -f
mosquitto_sub -u sentinel -P "$MQTT_SENTINEL_PASSWORD" -t 'sentinel/ev/#' -C 5
sentinel audit verify /opt/edge-sentinel/var/audit.jsonl
```

### Live drills (your lab only)

`scenarios/live/drills.py` needs `--i-own-this-lab` **and** `SENTINEL_LAB=1`. Single-host lab values:

```bash
export SENTINEL_LAB=1; cd /opt/edge-sentinel
sudo -E ip netns exec ran .venv/bin/python scenarios/live/drills.py s1 --i-own-this-lab --bind-ip 10.45.0.17   # camera-7 probes the PLC gateway
sudo -E .venv/bin/python scenarios/live/drills.py s2 --i-own-this-lab --smf-ip 127.0.0.4 --upf-ip 127.0.0.7  # FAR rewrite to the PFCP mirror only
```

See [SECURITY-SCENARIOS](SECURITY-SCENARIOS.md) for the full list. s2 sends PFCP to the **sensor mirror**, never to
the UPF, so the drill does not actually redirect traffic; restart robots with `start-lab.sh --permissive` to stage
the unsigned-command part.

## Optional pieces

- `--with-ros`: ROS 2 Jazzy, TurtleBot3/Nav2 (if available for Jazzy), builds `sentinel_amr` in `/opt/sentinel_ws`.
  `ros2 launch sentinel_amr amr_cell.launch.py` (or `gazebo_amr.launch.py`). SROS2: `apps/amr/ros2/sros2_setup.sh`.
  For real-time control use the Ubuntu Pro real-time kernel (`pro enable realtime-kernel`).
- `--llm ovms`: OpenVINO Model Server in Docker serving `OpenVINO/Qwen2.5-7B-Instruct-int8-ov` (or your fine-tuned
  export, `/etc/edge-sentinel/llm.env`). `--llm llamacpp`: llama.cpp built with `GGML_NATIVE=ON` (AMX kernels on Xeon).
  Without an LLM the Tier B narrator uses deterministic templates; the gate behaves identically.
- Containers: `docker compose -f deploy/docker/docker-compose.yml up -d --build` (add `--profile llm`); the 5G core
  stays native.

## Uninstall

```bash
sudo systemctl disable --now 'sentinel-*'; sudo nft delete table inet sentinel; sudo ip netns del ran
sudo ip link del plant0; sudo rm -rf /opt/edge-sentinel /etc/edge-sentinel /etc/systemd/system/sentinel-*
```
