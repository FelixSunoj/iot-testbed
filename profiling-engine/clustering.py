#!/usr/bin/env python3
"""
Behavioural clustering of device profiles (mid-semester feedback: "Could a
generic system be introduced?", "Can generalise topics/devices in a certain
radius. Proximity, clustering.").

Idea: devices that behave alike (same topic structure, similar timing and
message sizes) are grouped, and each group gets a GENERIC TEMPLATE profile.
That template is used for:
  * cold start / generic policy - a known device that produced too little
    traffic during its learning window is given its group's template as a
    *provisional* policy (instead of deny-all) and is automatically
    re-learned later;
  * explanation - clusters.json shows which devices the system considers
    "the same kind of thing", and whether that matches their declared type.

Distance between two profiles is a number in [0, 1]:

    distance = w * (1 - Jaccard(structure_a, structure_b))
             + (1 - w) * behaviour_difference

  structure  = set of "direction:relative-subtopic" pairs, with the device id
               stripped (devices/plug1/status and devices/plug2/status are
               both "pub:status"), so different devices can be compared;
  behaviour  = for publish subtopics both devices share, the average relative
               difference of mean publish interval and mean payload size
               (|a-b| / max(a,b)); 1.0 if they share none.

"Proximity / radius": devices are grouped with complete-linkage
agglomerative clustering - two groups are only merged if EVERY pair of
devices across them is within CLUSTER_RADIUS of each other, i.e. each
cluster's diameter in behaviour-space is at most the radius. No external
libraries are needed (stdlib only) and the result is deterministic.
"""
import os
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone

import topic_model

CLUSTER_RADIUS = float(os.environ.get("CLUSTER_RADIUS", "0.35"))
STRUCTURE_WEIGHT = float(os.environ.get("CLUSTER_STRUCTURE_WEIGHT", "0.7"))
TEMPLATE_MIN_SHARE = float(os.environ.get("TEMPLATE_MIN_SHARE", "0.5"))


def _features(profile):
    device_id = profile["device_id"]
    structure = set()
    pub_stats = {}
    for topic, t in profile.get("topics", {}).items():
        rel = topic_model.relative_subtopic(device_id, topic)
        for direction in t.get("directions", []):
            structure.add(f"{direction}:{rel}")
        if "pub" in t.get("directions", []):
            pub_stats[rel] = (t.get("avg_interval_seconds"), t.get("payload_bytes_avg"))
    return structure, pub_stats


def _rel_diff(a, b):
    if a is None or b is None:
        return None
    m = max(abs(a), abs(b))
    return 0.0 if m == 0 else abs(a - b) / m


def distance(profile_a, profile_b, structure_weight=None):
    w = STRUCTURE_WEIGHT if structure_weight is None else structure_weight
    sa, ba = _features(profile_a)
    sb, bb = _features(profile_b)
    union = sa | sb
    jaccard = len(sa & sb) / len(union) if union else 1.0

    per_topic = []
    for rel in sorted(set(ba) & set(bb)):
        diffs = [d for d in (_rel_diff(ba[rel][0], bb[rel][0]), _rel_diff(ba[rel][1], bb[rel][1])) if d is not None]
        if diffs:
            per_topic.append(sum(diffs) / len(diffs))
    behaviour = sum(per_topic) / len(per_topic) if per_topic else 1.0

    return round(w * (1 - jaccard) + (1 - w) * behaviour, 4)


def _median(values):
    values = [v for v in values if v is not None]
    return round(statistics.median(values), 2) if values else None


def build_template(member_profiles, min_share=None):
    """Generic profile for a cluster, expressed in relative subtopics."""
    min_share = TEMPLATE_MIN_SHARE if min_share is None else min_share
    n = len(member_profiles)
    seen = Counter()
    directions = defaultdict(set)
    stats = defaultdict(lambda: defaultdict(list))
    for p in member_profiles:
        for topic, t in p.get("topics", {}).items():
            rel = topic_model.relative_subtopic(p["device_id"], topic)
            seen[rel] += 1
            directions[rel] |= set(t.get("directions", []))
            for key in ("avg_interval_seconds", "payload_bytes_avg", "payload_bytes_min", "payload_bytes_max"):
                stats[rel][key].append(t.get(key))

    topics = {}
    for rel, count in sorted(seen.items()):
        share = count / n if n else 0
        if share + 1e-9 < min_share:
            continue
        s = stats[rel]
        topics[rel] = {
            "directions": sorted(directions[rel]),
            "member_share": round(share, 2),
            "avg_interval_seconds": _median(s["avg_interval_seconds"]),
            "payload_bytes_avg": _median(s["payload_bytes_avg"]),
            "payload_bytes_min": min([v for v in s["payload_bytes_min"] if v is not None], default=None),
            "payload_bytes_max": max([v for v in s["payload_bytes_max"] if v is not None], default=None),
        }
    return {"min_share": min_share, "topics": topics}


def cluster_profiles(profiles, radius=None, structure_weight=None):
    """
    profiles: {device_id: profile}. Only observed (non-provisional) profiles
    with at least one learned topic take part - a template-derived profile
    would trivially match its own template.
    """
    radius = CLUSTER_RADIUS if radius is None else radius
    w = STRUCTURE_WEIGHT if structure_weight is None else structure_weight
    ids = sorted(d for d, p in profiles.items() if p.get("topics") and not p.get("provisional"))

    dist = {}
    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            dist[(a, b)] = dist[(b, a)] = distance(profiles[a], profiles[b], w)

    def linkage(c1, c2):  # complete linkage = largest pairwise distance
        return max(dist[(a, b)] for a in c1 for b in c2)

    clusters = [[d] for d in ids]
    while len(clusters) > 1:
        best = None
        for i in range(len(clusters)):
            for j in range(i + 1, len(clusters)):
                d = linkage(clusters[i], clusters[j])
                if best is None or d < best[0]:
                    best = (d, i, j)
        if best[0] > radius:
            break
        _, i, j = best
        clusters[i] = sorted(clusters[i] + clusters[j])
        del clusters[j]

    clusters.sort(key=lambda c: c[0])
    out_clusters = []
    assignments = {}
    for n, members in enumerate(clusters, start=1):
        cid = f"C{n}"
        types = Counter(profiles[m].get("device_type", "unknown") for m in members)
        diameter = max((dist[(a, b)] for a in members for b in members if a < b), default=0.0)
        out_clusters.append({
            "cluster_id": cid,
            "members": members,
            "device_types": dict(types),
            "type_consistent": len(types) == 1,
            "diameter": round(diameter, 4),
            "template": build_template([profiles[m] for m in members]),
        })
        for m in members:
            assignments[m] = cid

    # Same declared type, different behaviour -> worth a human look.
    by_type = defaultdict(set)
    for c in out_clusters:
        for m in c["members"]:
            by_type[profiles[m].get("device_type", "unknown")].add(c["cluster_id"])
    type_splits = {t: sorted(cs) for t, cs in by_type.items() if len(cs) > 1}

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "method": "complete-linkage agglomerative clustering on behavioural distance",
        "radius": radius,
        "structure_weight": w,
        "clusters": out_clusters,
        "assignments": assignments,
        "pairwise_distances": {f"{a}|{b}": dist[(a, b)] for a in ids for b in ids if a < b},
        "type_splits": type_splits,
    }


def template_for_type(clusters_doc, device_type):
    """Pick the cluster that best represents a declared device type (most members of that type)."""
    if not clusters_doc:
        return None
    best = None
    for c in clusters_doc.get("clusters", []):
        count = c["device_types"].get(device_type, 0)
        if count and (best is None or count > best[0]):
            best = (count, c)
    return best[1] if best else None


def instantiate_template(cluster, device_id, device_type, version, granularity="exact", min_siblings=3):
    """Turn a cluster template into a provisional profile for a specific device."""
    topics = {}
    for rel, t in cluster["template"]["topics"].items():
        topics[topic_model.absolute_topic(device_id, rel)] = {
            "directions": t["directions"],
            "message_count": 0,
            "avg_interval_seconds": t["avg_interval_seconds"],
            "interval_stdev_seconds": None,
            "payload_bytes_min": t["payload_bytes_min"],
            "payload_bytes_max": t["payload_bytes_max"],
            "payload_bytes_avg": t["payload_bytes_avg"],
            "payload_bytes_stdev": None,
        }
    acl_topics = topic_model.generalise(
        device_id, {tp: v["directions"] for tp, v in topics.items()}, granularity, min_siblings)
    now = datetime.now(timezone.utc).isoformat()
    return {
        "device_id": device_id,
        "device_type": device_type,
        "profile_version": version,
        "source": "cluster_template",
        "template_cluster": cluster["cluster_id"],
        "provisional": True,
        "granularity": granularity,
        "observation_window_start": None,
        "observation_window_end": None,
        "topics": topics,
        "acl_topics": acl_topics,
        "excluded_topics": [],
        "needs_review": True,
        "generated_at": now,
    }
