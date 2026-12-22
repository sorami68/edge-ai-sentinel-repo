"""Shared helpers for plant apps and collectors: publish event *copies* to the Sentinel bus."""
from __future__ import annotations

import os
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from edgesentinel.bus import MqttBus  # noqa: E402
from edgesentinel.events import Event  # noqa: E402


class Publisher:
    """MQTT publisher if SENTINEL_MQTT_HOST is set, otherwise prints JSON lines (pipe-able)."""

    def __init__(self, client_id: str):
        host = os.environ.get("SENTINEL_MQTT_HOST")
        self.bus = None
        if host:
            self.bus = MqttBus(host, int(os.environ.get("SENTINEL_MQTT_PORT", "1883")),
                               os.environ.get("SENTINEL_MQTT_TOPIC", "sentinel/ev"),
                               tls=os.environ.get("SENTINEL_MQTT_TLS") == "1", client_id=client_id,
                               cafile=os.environ.get("SENTINEL_MQTT_CA"), certfile=os.environ.get("SENTINEL_MQTT_CERT"),
                               keyfile=os.environ.get("SENTINEL_MQTT_KEY"))
            self.bus.client.connect(self.bus.host, self.bus.port, keepalive=30)
            self.bus.client.loop_start()

    def __call__(self, ev: Event) -> None:
        if self.bus:
            self.bus.publish(ev)
        else:
            print(ev.to_json(), flush=True)


def bind_socket(sock: socket.socket, bind_ip: str | None, iface: str | None = None) -> None:
    """Send from the UE address so the traffic really crosses the 5G user plane (UERANSIM uesimtunX)."""
    if iface and hasattr(socket, "SO_BINDTODEVICE"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
    if bind_ip:
        sock.bind((bind_ip, 0))
