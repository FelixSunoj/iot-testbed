#!/usr/bin/env python3
"""
Enforcement / security-incident-response gateway (AT2 2.1 "security
enforcement gateway"): watches the broker log for policy violations and
quarantines a device (revokes its ACL entirely) once it crosses a
violation threshold. Two violation types are detected, matching AT2's two
required attack scenarios:

  * "establishing an unauthorised outbound connection" -> an ACL-denied
    PUBLISH (the broker's own enforcement rejects it; we react to it).
  * "port scanning"                                    -> modelled at the
    MQTT layer as a client subscribing to topics outside its own device
    namespace in quick succession. This can't be read off an ACL-denied
    log line (see log_parser.py's docstring — Mosquitto grants the SUBACK
    regardless and just silently drops delivery), so it is detected
    behaviourally instead: N distinct out-of-namespace subscribe attempts
    from one identity within a short window counts as reconnaissance.
"""
import os
import signal
import subprocess
import time
from collections import defaultdict, deque

import db
import policy
from log_parser import MosquittoLogParser, tail_follow

LOG_PATH = os.environ.get("MOSQUITTO_LOG_PATH", "/mosquitto/log/mosquitto.log")
DB_PATH = os.environ.get("DB_PATH", "/shared/data/testbed.db")

RECON_WINDOW_SECONDS = float(os.environ.get("RECON_WINDOW_SECONDS", "15"))
RECON_THRESHOLD = int(os.environ.get("RECON_THRESHOLD", "3"))
VIOLATION_WINDOW_SECONDS = float(os.environ.get("VIOLATION_WINDOW_SECONDS", "30"))
VIOLATION_THRESHOLD = int(os.environ.get("VIOLATION_THRESHOLD", "3"))


def reload_broker():
    try:
        out = subprocess.check_output(["pgrep", "-f", "mosquitto -c"]).decode().split()
        for pid in out:
            os.kill(int(pid), signal.SIGHUP)
        return True
    except Exception as exc:
        print(f"[enforcer] could not reload broker: {exc}", flush=True)
        return False


def quarantine(conn, quarantined_ids, device_id, reason):
    if device_id in quarantined_ids:
        return
    quarantined_ids.add(device_id)
    db.upsert_device(conn, device_id, status="quarantined")
    db.log_event(conn, device_id, "quarantined", detail=reason)
    print(f"[enforcer] QUARANTINING {device_id}: {reason}", flush=True)

    profiles = policy.load_profiles()
    policy.generate_acl(profiles=profiles, quarantined_ids=quarantined_ids)
    reload_broker()


def load_existing_quarantine(conn):
    rows = conn.execute("SELECT device_id FROM devices WHERE status='quarantined'").fetchall()
    return {r[0] for r in rows}


def main():
    conn = db.connect(DB_PATH)
    quarantined_ids = load_existing_quarantine(conn)
    if quarantined_ids:
        print(f"[enforcer] resuming with existing quarantine set: {quarantined_ids}", flush=True)

    parser = MosquittoLogParser()
    # device_id -> deque[timestamp] of ALL violations (for the general threshold)
    violations = defaultdict(deque)
    # device_id -> deque[(timestamp, topic)] of out-of-namespace subscribe attempts
    recon_probes = defaultdict(deque)

    print("[enforcer] watching for policy violations...", flush=True)

    for line in tail_follow(LOG_PATH):
        for ev in parser.feed_line(line):
            now = time.time()
            device_id = ev.username
            if not device_id or device_id in quarantined_ids:
                continue

            if ev.kind == "publish" and ev.allowed is False:
                violations[device_id].append(now)
                db.log_event(conn, device_id, "acl_denied_publish", topic=ev.topic,
                              detail="unauthorised outbound / off-profile publish blocked by MQTT ACL")

            elif ev.kind == "subscribe":
                own_prefix = f"devices/{device_id}/"
                if not ev.topic.startswith(own_prefix):
                    dq = recon_probes[device_id]
                    dq.append((now, ev.topic))
                    while dq and now - dq[0][0] > RECON_WINDOW_SECONDS:
                        dq.popleft()
                    distinct_topics = {t for _, t in dq}
                    db.log_event(conn, device_id, "topic_scan_probe", topic=ev.topic,
                                  detail=f"subscribe outside own namespace ({len(distinct_topics)} distinct so far)")
                    if len(distinct_topics) >= RECON_THRESHOLD:
                        quarantine(conn, quarantined_ids, device_id,
                                   f"topic-scan pattern: {len(distinct_topics)} distinct out-of-namespace "
                                   f"topics probed within {RECON_WINDOW_SECONDS}s")
                        continue
                    violations[device_id].append(now)

            # General violation-threshold check (covers repeated publish denials too)
            dq = violations[device_id]
            while dq and now - dq[0] > VIOLATION_WINDOW_SECONDS:
                dq.popleft()
            if len(dq) >= VIOLATION_THRESHOLD:
                quarantine(conn, quarantined_ids, device_id,
                           f"{len(dq)} policy violations within {VIOLATION_WINDOW_SECONDS}s")


if __name__ == "__main__":
    main()
