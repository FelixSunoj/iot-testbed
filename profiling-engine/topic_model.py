#!/usr/bin/env python3
"""
Topic-level rules for the profiling engine (mid-semester feedback:
"How broad? Granular? What messages fit?" and "How to manage the
learning phase to ensure no issues?").

Two jobs live here so profiler.py, policy.py and clustering.py all apply
exactly the same rules:

1. LEARNING-PHASE SAFEGUARDS (exclusion_reason)
   Some traffic must never be learned as "normal", even during the
   learning window, because granting it afterwards would be unsafe:
     * broker system topics ($SYS/...)  - not device behaviour at all
     * wildcard subscriptions (+ / #)   - too broad to grant from one observation
     * topics outside devices/<id>/     - the learning-mode ACL already blocks
       PUBLISHes outside the namespace, but Mosquitto still writes a
       "Received SUBSCRIBE" line for an out-of-namespace SUBSCRIBE (it only
       withholds delivery), so without this check a compromised device could
       subscribe outside its namespace during learning and have that
       subscription granted permanently ("learning-phase poisoning").
   Excluded traffic is recorded in the profile (excluded_topics) and the
   profile is flagged needs_review, so a person can see what was left out.

2. TOPIC GRANULARITY (generalise)
   Decides how broad each generated ACL rule is:
     * exact     - one rule per observed topic (most restrictive; the
                   behaviour reported at the mid-semester checkpoint)
     * auto      - sibling topics with the same direction are merged into a
                   single-level wildcard (devices/<id>/+) once at least
                   min_siblings of them were observed; everything else exact
     * namespace - one rule for the device's whole subtree (devices/<id>/#);
                   most permissive, equivalent to the learning-mode ACL
   Whatever the mode, a generated rule never reaches outside the device's
   own devices/<id>/ namespace.
"""
from collections import defaultdict

GRANULARITY_MODES = ("exact", "auto", "namespace")


def namespace(device_id):
    return f"devices/{device_id}/"


def levels(topic):
    return topic.split("/")


def is_wildcard(topic):
    return any(level in ("+", "#") for level in levels(topic))


def is_system_topic(topic):
    return topic.startswith("$")


def in_namespace(device_id, topic):
    return topic.startswith(namespace(device_id))


def exclusion_reason(device_id, topic):
    """Return why `topic` must not be learned for `device_id`, or None if it is fine."""
    if is_system_topic(topic):
        return "broker system topic ($SYS) - never part of a device's normal profile"
    if is_wildcard(topic):
        return "wildcard topic filter - too broad to grant from observation alone"
    if not in_namespace(device_id, topic):
        return f"outside the device's own namespace ({namespace(device_id)})"
    return None


def relative_subtopic(device_id, topic):
    """devices/plug1/status -> status (device id stripped, so devices can be compared)."""
    ns = namespace(device_id)
    if topic.startswith(ns):
        return topic[len(ns):]
    return "abs:" + topic  # legacy profile topic outside the namespace; kept distinct


def absolute_topic(device_id, relative):
    if relative.startswith("abs:"):
        return relative[len("abs:"):]
    return namespace(device_id) + relative


def generalise(device_id, topic_directions, mode="exact", min_siblings=3):
    """
    topic_directions: {topic: iterable of "pub"/"sub"} for LEARNED topics only.
    Returns {acl_topic: {"directions": [...], "covers": [observed topics]}}.
    """
    if mode not in GRANULARITY_MODES:
        print(f"[topic_model] unknown TOPIC_GRANULARITY {mode!r}, falling back to 'exact'", flush=True)
        mode = "exact"

    if not topic_directions:
        return {}

    if mode == "namespace":
        union = set()
        for dirs in topic_directions.values():
            union |= set(dirs)
        return {namespace(device_id) + "#": {"directions": sorted(union), "covers": sorted(topic_directions)}}

    if mode == "exact":
        return {t: {"directions": sorted(set(d)), "covers": [t]} for t, d in sorted(topic_directions.items())}

    # auto: merge same-direction siblings under one parent into parent/+
    groups = defaultdict(list)
    for topic, dirs in topic_directions.items():
        parent = topic.rsplit("/", 1)[0] if "/" in topic else ""
        groups[(parent, tuple(sorted(set(dirs))))].append(topic)

    out = {}
    for (parent, dirs), members in sorted(groups.items()):
        collapsible = (
            len(members) >= min_siblings
            and parent
            and (parent + "/").startswith(namespace(device_id))  # never wider than the device's namespace
        )
        if collapsible:
            key = parent + "/+"
            entry = out.setdefault(key, {"directions": [], "covers": []})
            entry["directions"] = sorted(set(entry["directions"]) | set(dirs))
            entry["covers"] = sorted(set(entry["covers"]) | set(members))
        else:
            for topic in members:
                entry = out.setdefault(topic, {"directions": [], "covers": []})
                entry["directions"] = sorted(set(entry["directions"]) | set(dirs))
                entry["covers"] = sorted(set(entry["covers"]) | {topic})
    return dict(sorted(out.items()))
