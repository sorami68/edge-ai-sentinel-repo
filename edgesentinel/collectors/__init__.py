"""Live collectors. Each reads a *copy* (log, mirror, export) and publishes normalized events.

  python -m edgesentinel.collectors.syslog_rx   --port 5514           NSX DFW/IDPS, nftables, HyperArmor syslog
  python -m edgesentinel.collectors.suricata    --eve /var/log/suricata/eve.json
  python -m edgesentinel.collectors.open5gs     --amf-log /var/log/open5gs/amf.log
  sudo python -m edgesentinel.collectors.pfcp_sensor --iface <N4 mirror iface>
  sudo python -m edgesentinel.collectors.flowmeter   --iface ogstun --iface ogstun2
All publish to MQTT when SENTINEL_MQTT_HOST is set, else print JSON lines.
"""
