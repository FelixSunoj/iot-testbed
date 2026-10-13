#!/usr/bin/env python3
"""
Backend API + web dashboard (AT2 2.1 "backend and dashboard").

Read-only over the shared SQLite DB the profiling engine and enforcement
gateway write to, plus the JSON profile files, so this service can be
restarted/redeployed independently of the rest of the pipeline.
"""
import glob
import json
import os

from flask import Flask, jsonify, render_template

import db

DB_PATH = os.environ.get("DB_PATH", "/shared/data/testbed.db")
PROFILES_DIR = os.environ.get("PROFILES_DIR", "/shared/profiles")
ANALYSIS_DIR = os.environ.get("ANALYSIS_DIR", "/shared/analysis")

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/summary")
def api_summary():
    conn = db.connect(DB_PATH)
    devices = conn.execute("SELECT status, COUNT(*) c FROM devices GROUP BY status").fetchall()
    status_counts = {r["status"]: r["c"] for r in devices}

    traffic = conn.execute("SELECT allowed, COUNT(*) c FROM traffic_log GROUP BY allowed").fetchall()
    traffic_counts = {("allowed" if r["allowed"] else "denied"): r["c"] for r in traffic}

    events = conn.execute("SELECT event_type, COUNT(*) c FROM security_events GROUP BY event_type").fetchall()
    event_counts = {r["event_type"]: r["c"] for r in events}

    conn.close()
    return jsonify({
        "device_status_counts": status_counts,
        "traffic_counts": traffic_counts,
        "event_type_counts": event_counts,
    })


@app.route("/api/devices")
def api_devices():
    conn = db.connect(DB_PATH)
    rows = conn.execute(
        "SELECT device_id, device_type, status, first_seen, last_seen FROM devices ORDER BY device_id"
    ).fetchall()
    conn.close()

    assignments = (load_clusters() or {}).get("assignments", {})
    devices = []
    for r in rows:
        d = dict(r)
        profile_path = os.path.join(PROFILES_DIR, f"{r['device_id']}.json")
        profile = {}
        if os.path.exists(profile_path):
            try:
                with open(profile_path) as f:
                    profile = json.load(f)
            except (OSError, ValueError):
                profile = {}  # mid-write; next refresh will pick it up
        d["learned_topic_count"] = len(profile.get("topics", {}))
        d["acl_rule_count"] = len(profile.get("acl_topics", profile.get("topics", {})))
        d["profile_version"] = profile.get("profile_version")
        d["granularity"] = profile.get("granularity")
        d["needs_review"] = bool(profile.get("needs_review"))
        d["excluded_count"] = len(profile.get("excluded_topics", []))
        d["provisional"] = bool(profile.get("provisional"))
        d["cluster_id"] = assignments.get(r["device_id"])
        devices.append(d)
    return jsonify(devices)


def load_clusters():
    path = os.path.join(ANALYSIS_DIR, "clusters.json")
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


@app.route("/api/clusters")
def api_clusters():
    """Behavioural clusters + generic templates written by profiling-engine/clustering.py."""
    doc = load_clusters()
    if doc is None:
        return jsonify({"clusters": [], "assignments": {}, "note": "no clusters yet (learning in progress)"})
    return jsonify(doc)


@app.route("/api/devices/<device_id>/profile")
def api_device_profile(device_id):
    path = os.path.join(PROFILES_DIR, f"{device_id}.json")
    if not os.path.exists(path):
        return jsonify({"error": "no profile yet"}), 404
    with open(path) as f:
        return jsonify(json.load(f))


@app.route("/api/events")
def api_events():
    conn = db.connect(DB_PATH)
    rows = conn.execute(
        "SELECT ts, device_id, event_type, topic, detail FROM security_events ORDER BY id DESC LIMIT 100"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/traffic")
def api_traffic():
    conn = db.connect(DB_PATH)
    rows = conn.execute(
        "SELECT ts, device_id, topic, direction, payload_bytes, allowed FROM traffic_log ORDER BY id DESC LIMIT 100"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
