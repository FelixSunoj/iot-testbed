#!/usr/bin/env python3
"""
Attack scenario 2 (AT2 2.1): "port scanning", modelled at the MQTT
application layer as topic reconnaissance — a compromised device probing
other devices' topics in quick succession to map out what else is on the
network, the way a port scan maps out open services on other hosts.

Usage:
    python attack_topic_scan.py --device camera1 --password camera1-demo-pass --broker localhost
"""
import argparse
import time

import paho.mqtt.client as mqtt

DEFAULT_PROBE_TOPICS = [
    "devices/plug1/status", "devices/plug1/cmd", "devices/plug1/heartbeat",
    "devices/sensor1/reading", "devices/sensor1/cmd", "devices/sensor1/heartbeat",
    "$SYS/broker/clients/total", "devices/+/cmd",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", default="mosquitto")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--device", required=True, help="stolen device username to impersonate")
    ap.add_argument("--password", required=True)
    ap.add_argument("--probe-delay", type=float, default=0.3)
    args = ap.parse_args()

    client_id = f"{args.device}-SCANNER-{int(time.time())}"
    client = mqtt.Client(client_id=client_id, callback_api_version=mqtt.CallbackAPIVersion.VERSION2)
    client.username_pw_set(args.device, args.password)
    client.connect(args.broker, args.port, keepalive=30)
    client.loop_start()
    time.sleep(0.5)

    print(f"[attack] impersonating '{args.device}' (client_id={client_id}) -> probing "
          f"{len(DEFAULT_PROBE_TOPICS)} out-of-namespace topics")
    for topic in DEFAULT_PROBE_TOPICS:
        client.subscribe(topic, qos=0)
        print(f"[attack]   subscribed to {topic}")
        time.sleep(args.probe_delay)

    time.sleep(0.5)
    client.loop_stop()
    client.disconnect()
    print("[attack] done — the enforcement gateway should quarantine this device shortly")


if __name__ == "__main__":
    main()
