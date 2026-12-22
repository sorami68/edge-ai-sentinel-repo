"""Event bus: in-process for lite mode and tests, MQTT (Mosquitto) for the live lab / VCF.

Collectors on other VMs publish JSON events to `<topic>/<source>`; the Sentinel subscribes
read-only. Use MQTT over TLS with client certificates in production (mosquitto `require_certificate true`).
"""
from __future__ import annotations

import queue
import threading
from typing import Callable

from .events import Event

Handler = Callable[[Event], None]


class MemoryBus:
    def __init__(self) -> None:
        self._subs: list[Handler] = []

    def subscribe(self, fn: Handler) -> None:
        self._subs.append(fn)

    def publish(self, ev: Event) -> None:
        for fn in list(self._subs):
            fn(ev)

    def start(self) -> None:  # symmetry with MqttBus
        pass

    def stop(self) -> None:
        pass


class MqttBus:
    def __init__(self, host: str, port: int = 1883, topic: str = "sentinel/ev", tls: bool = False,
                 client_id: str = "sentinel", cafile: str | None = None, certfile: str | None = None,
                 keyfile: str | None = None) -> None:
        import paho.mqtt.client as mqtt  # lazy: only needed in live mode

        self.topic = topic.rstrip("/")
        self._subs: list[Handler] = []
        self._q: "queue.Queue[Event]" = queue.Queue(maxsize=100_000)
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
        import os
        if os.environ.get("SENTINEL_MQTT_USER"):
            self.client.username_pw_set(os.environ["SENTINEL_MQTT_USER"], os.environ.get("SENTINEL_MQTT_PASSWORD"))
        if tls:
            self.client.tls_set(ca_certs=cafile, certfile=certfile, keyfile=keyfile)
        self.client.on_message = self._on_message
        self.client.on_connect = lambda c, u, f, rc, p=None: c.subscribe(self.topic + "/#", qos=0)
        self.host, self.port = host, port
        self._worker: threading.Thread | None = None
        self._running = False

    def _on_message(self, client, userdata, msg) -> None:
        try:
            self._q.put_nowait(Event.from_json(msg.payload))
        except Exception:
            pass  # malformed input is dropped, never crashes the guard

    def subscribe(self, fn: Handler) -> None:
        self._subs.append(fn)

    def publish(self, ev: Event) -> None:
        self.client.publish(f"{self.topic}/{ev.source}", ev.to_json(), qos=0)

    def _drain(self) -> None:
        while self._running:
            try:
                ev = self._q.get(timeout=0.5)
            except queue.Empty:
                continue
            for fn in list(self._subs):
                try:
                    fn(ev)
                except Exception as e:  # keep consuming
                    print(f"[bus] handler error: {e}")

    def start(self) -> None:
        self.client.connect(self.host, self.port, keepalive=30)
        self.client.loop_start()
        self._running = True
        self._worker = threading.Thread(target=self._drain, daemon=True)
        self._worker.start()

    def stop(self) -> None:
        self._running = False
        self.client.loop_stop()
        self.client.disconnect()


def make_bus(cfg: dict) -> MemoryBus | MqttBus:
    b = cfg.get("bus", {})
    if b.get("backend") == "mqtt":
        import os
        m = b["mqtt"]
        return MqttBus(os.environ.get("SENTINEL_MQTT_HOST", m["host"]), int(m.get("port", 1883)), m.get("topic", "sentinel/ev"), bool(m.get("tls")),
                       cafile=m.get("cafile"), certfile=m.get("certfile"), keyfile=m.get("keyfile"))
    return MemoryBus()
