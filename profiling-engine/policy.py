#!/usr/bin/env python3
"""
Converts stored behavioural profiles (shared/profiles/<device_id>.json) into
a Mosquitto ACL file. This is the concrete implementation of AT2 2.1's
"Converting a profile into access control policies automatically" step.

Rule of thumb: a topic the device was observed *publishing* to becomes a
`write` rule; a topic it was observed *subscribing* to becomes a `read`
rule; a topic seen in both directions becomes `readwrite`. Nothing outside
the learned rule set is granted — any communication that deviates from
the learned pattern is therefore denied by default, per AT2 objective
"Disallow communications deviating from that learned pattern".

Since the mid-semester review:
  * Rules come from the profile's `acl_topics` (see topic_model.generalise),
    so the TOPIC_GRANULARITY setting decides how broad each rule is.
    Profiles written before that change (no `acl_topics`) still work.
    This file deliberately imports nothing project-specific, so the
    enforcement gateway's identical copy needs no new files.
  * Devices that are currently (re-)learning get a namespace-confined block
    (devices/<id>/#) instead of their learned rules. The set of learning
    devices is read from a small shared state file written by the profiling
    engine, so the enforcement gateway — which calls generate_acl() when it
    quarantines a device and was deliberately left unchanged — automatically
    preserves an in-progress re-learn.
  * Quarantine always wins: a quarantined device gets no block at all, even
    if it was mid re-learn.

Can be run standalone (`python policy.py`) to regenerate the ACL from
whatever is currently in the profiles directory, or imported and called
by profiler.py / enforcer.py.
"""
import glob
import json
import os
from datetime import datetime, timezone

PROFILES_DIR = os.environ.get("PROFILES_DIR", "/shared/profiles")
ACL_OUTPUT_PATH = os.environ.get("ACL_OUTPUT_PATH", "/mosquitto/config/acl.conf")
NFT_NOTES_PATH = os.environ.get("NFT_NOTES_PATH", os.path.join(PROFILES_DIR, "network_layer_rules.nft.txt"))
LEARNING_STATE_PATH = os.environ.get("LEARNING_STATE_PATH", "/shared/control/learning_state.json")
MONITOR_USER = os.environ.get("MONITOR_MQTT_USER", "")  # left blank now log-tailing replaced the monitor subscriber


def _namespace(device_id):
    return f"devices/{device_id}/"


def _acl_mode(directions):
    """pub only -> write, sub only -> read, both -> readwrite."""
    directions = set(directions)
    if {"pub", "sub"} <= directions:
        return "readwrite"
    if "sub" in directions:
        return "read"
    return "write"


def load_profiles():
    """Load every <device_id>.json profile (top level only — history/ holds archived versions)."""
    profiles = {}
    for path in sorted(glob.glob(os.path.join(PROFILES_DIR, "*.json"))):
        try:
            with open(path) as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and "device_id" in data:
            profiles[data["device_id"]] = data
    return profiles


def read_learning_ids():
    try:
        with open(LEARNING_STATE_PATH) as f:
            return set(json.load(f).get("learning", []))
    except (OSError, ValueError):
        return set()


def write_learning_ids(device_ids):
    os.makedirs(os.path.dirname(LEARNING_STATE_PATH), exist_ok=True)
    tmp = LEARNING_STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"learning": sorted(device_ids), "updated_at": datetime.now(timezone.utc).isoformat()}, f, indent=2)
    os.replace(tmp, LEARNING_STATE_PATH)


def learning_lines_for_device(device_id):
    return [
        f"user {device_id}",
        "# (re)learning: confined to its own namespace while behaviour is observed",
        f"topic readwrite {_namespace(device_id)}#",
    ]


def acl_lines_for_device(device_id, profile):
    lines = [f"user {device_id}"]
    source = profile.get("source", "observed")
    version = profile.get("profile_version", 1)
    granularity = profile.get("granularity", "exact")
    if profile.get("provisional"):
        lines.append(f"# PROVISIONAL policy (source: {source}"
                     f"{', cluster ' + profile['template_cluster'] if profile.get('template_cluster') else ''})"
                     " - automatic re-learn scheduled")
    else:
        lines.append(f"# profile v{version}, source: {source}, granularity: {granularity}")

    rules = profile.get("acl_topics")
    if rules is None:  # profile written before acl_topics existed
        rules = {t: {"directions": v["directions"]} for t, v in profile.get("topics", {}).items()}
    if not rules:
        # No usable traffic at all for this device — fail safe to deny-all.
        lines.append("# no traffic learned -> deny-all")
        return lines
    for topic in sorted(rules):
        lines.append(f"topic {_acl_mode(rules[topic]['directions'])} {topic}")
    return lines


def generate_acl(profiles=None, quarantined_ids=None, output_path=None, learning_ids=None):
    profiles = profiles if profiles is not None else load_profiles()
    quarantined_ids = set(quarantined_ids or ())
    learning_ids = set(learning_ids) if learning_ids is not None else read_learning_ids()
    output_path = output_path or ACL_OUTPUT_PATH

    header = [
        "# --- AUTO-GENERATED ACL ---",
        f"# Generated {datetime.now(timezone.utc).isoformat()} by profiling-engine/policy.py",
        "# Each block below is derived automatically from that device's observed",
        "# behavioural profile (shared/profiles/<device>.json). Do not hand-edit —",
        "# re-running the profiling engine / policy.py will overwrite this file.",
        "# A device with no block here (e.g. quarantined) gets Mosquitto's",
        "# default-deny: no matching ACL rule = no access.",
        "",
    ]

    body = []
    for device_id in sorted(set(profiles) | learning_ids):
        if device_id in quarantined_ids:
            body.append(f"# {device_id}: QUARANTINED — access revoked, see security_events")
        elif device_id in learning_ids:
            body.extend(learning_lines_for_device(device_id))
        else:
            body.extend(acl_lines_for_device(device_id, profiles[device_id]))
        body.append("")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        f.write("\n".join(header + body) + "\n")

    _write_network_layer_notes(set(profiles) | learning_ids, quarantined_ids)
    return output_path


def _write_network_layer_notes(device_ids, quarantined_ids):
    """
    Documents the equivalent host-firewall (nftables) posture. MQTT topics
    are an application-layer (L7) concept with no direct 1:1 mapping to
    nftables' L3/L4 rules, so for this checkpoint the *topic-level* policy
    is enforced by the MQTT ACL above, and the network layer is only
    responsible for keeping devices confined to the gateway/broker in the
    first place. This split is a deliberate scope decision, not an
    oversight — see the mid-sem report's "improvements" discussion.
    """
    lines = [
        "# Host-firewall (nftables) posture — enforced on the Docker host, not inside",
        "# this container. Generated for documentation / manual application; the",
        "# project's live, tested enforcement point for this checkpoint is the MQTT",
        "# ACL above, which operates at topic (L7) granularity that nftables cannot.",
        "table inet iot_gateway {",
        "  chain forward {",
        "    type filter hook forward priority 0; policy drop;",
        "    ip saddr { %s } tcp dport 1883 accept  # profiled devices -> broker only" % (
            ", ".join(sorted(d for d in device_ids if d not in quarantined_ids)) or "<none yet>"
        ),
        "    ip saddr { %s } drop  # quarantined devices -> nothing" % (
            ", ".join(sorted(quarantined_ids)) or "<none>"
        ),
        "  }",
        "}",
    ]
    os.makedirs(os.path.dirname(NFT_NOTES_PATH), exist_ok=True)
    with open(NFT_NOTES_PATH, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    path = generate_acl()
    print(f"Wrote ACL to {path}")
