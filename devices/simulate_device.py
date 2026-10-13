#!/usr/bin/env python3
"""
Simulated MQTT IoT device.

Each device type publishes/subscribes on a distinct, realistic pattern so
the profiling engine has genuinely different behaviour to learn per device
(topics used, message frequency, payload size) — this is what AT2 section
2.1 calls "at least three simulated MQTT-based devices (e.g. smart plug,
smart camera, humidity and temperature sensor)".

Configured entirely by environment variables so the same image is reused
for all three device containers in docker-compose.yml.
"""
import json
import os
import random
import ssl
import sys
import time
from datetime import datetime, timezone

import paho.mqtt.client as mqtt

DEVICE_ID = os.environ["DEVICE_ID"]                 # e.g. plug1
DEVICE_TYPE = os.environ["DEVICE_TYPE"]              # smart_plug | smart_camera | temp_humidity_sensor
BROKER_HOST = os.environ.get("BROKER_HOST", "mosquitto")
BROKER_PORT = int(os.environ.get("BROKER_PORT", "1883"))
MQTT_USERNAME = os.environ.get("MQTT_USERNAME", DEVICE_ID)
MQTT_PASSWORD = os.environ["MQTT_PASSWORD"]

BASE_TOPIC = f"devices/{DEVICE_ID}"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


class DeviceProfile:
    """Defines each device type's normal, in-profile behaviour."""

    PROFILES = {
        "smart_plug": {
            "publishes": [
                # (subtopic, interval_seconds, payload_fn)
                ("status", 15, lambda: {"power_w": round(random.uniform(0.5, 65.0), 1),
                                         "relay": random.choice(["on", "off"])}),
                ("heartbeat", 30, lambda: {"uptime_s": int(time.time())}),
            ],
            "subscribes": [f"{BASE_TOPIC}/cmd"],
        },
        "smart_camera": {
            "publishes": [
                ("motion", 8, lambda: {"detected": random.choice([True, False, False, False])}),
                ("snapshot_meta", 20, lambda: {"bytes": random.randint(18000, 42000),
                                                "resolution": "1280x720"}),
                ("heartbeat", 30, lambda: {"uptime_s": int(time.time())}),
            ],
            "subscribes": [f"{BASE_TOPIC}/cmd"],
        },
        "temp_humidity_sensor": {
            "publishes": [
                ("reading", 10, lambda: {"temp_c": round(random.uniform(18.0, 26.0), 1),
                                          "humidity_pct": round(random.uniform(35.0, 60.0), 1)}),
                ("heartbeat", 60, lambda: {"uptime_s": int(time.time())}),
            ],
            "subscribes": [f"{BASE_TOPIC}/cmd"],
        },
    }

    @classmethod
    def get(cls, device_type):
        if device_type not in cls.PROFILES:
            raise ValueError(f"Unknown DEVICE_TYPE {device_type!r}, expected one of {list(cls.PROFILES)}")
        return cls.PROFILES[device_type]


def on_connect(client, userdata, flags, reason_code, properties=None):
    profile = userdata["profile"]
    print(f"[{DEVICE_ID}] connected (rc={reason_code})", flush=True)
    for sub_topic in profile["subscribes"]:
        client.subscribe(sub_topic, qos=0)
        print(f"[{DEVICE_ID}] subscribed to {sub_topic}", flush=True)


def on_message(client, userdata, msg):
    print(f"[{DEVICE_ID}] received on {msg.topic}: {msg.payload!r}", flush=True)


def main():
    profile = DeviceProfile.get(DEVICE_TYPE)

    client = mqtt.Client(
        client_id=DEVICE_ID,
        userdata={"profile": profile},
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
    )
    client.username_pw_set(MQTT_USERNAME, MQTT_PASSWORD)
    client.on_connect = on_connect
    client.on_message = on_message

    # Retry connect — the broker container may still be starting.
    for attempt in range(30):
        try:
            client.connect(BROKER_HOST, BROKER_PORT, keepalive=30)
            break
        except (ConnectionRefusedError, OSError) as exc:
            print(f"[{DEVICE_ID}] broker not ready ({exc}), retry {attempt + 1}/30", flush=True)
            time.sleep(2)
    else:
        print(f"[{DEVICE_ID}] could not reach broker, exiting", file=sys.stderr)
        sys.exit(1)

    client.loop_start()

    next_publish = {topic: 0.0 for topic, _, _ in profile["publishes"]}
    try:
        while True:
            now = time.time()
            for subtopic, interval, payload_fn in profile["publishes"]:
                if now >= next_publish[subtopic]:
                    payload = payload_fn()
                    payload["ts"] = now_iso()
                    topic = f"{BASE_TOPIC}/{subtopic}"
                    client.publish(topic, json.dumps(payload), qos=0)
                    print(f"[{DEVICE_ID}] -> {topic}: {payload}", flush=True)
                    # small jitter so devices don't all fire in lockstep
                    next_publish[subtopic] = now + interval + random.uniform(-1, 1)
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
