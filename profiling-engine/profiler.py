#!/usr/bin/env python3
"""
Profiling engine (AT2 2.1 "behaviour profiling engine").

Observes the broker's traffic (via the Mosquitto log, see log_parser.py for
why), builds a per-device behavioural profile, stores it as JSON, converts
it into an access-control policy (policy.py) and reloads the broker.

Updated after the mid-semester review (supervisor feedback, Oct 2026):

  Learning-phase safeguards ("how to manage the learning phase?")
    - wildcard / $SYS / out-of-namespace traffic is never learned: it is
      recorded under excluded_topics, raised as a `learning_anomaly` event,
      and the profile is flagged needs_review (rules in topic_model.py);
    - a published topic must be seen at least MIN_PUBLISH_OBSERVATIONS
      times to be learned, so a one-off message does not become a permanent
      permission. Subscriptions are exempt: an MQTT client normally
      subscribes once per connection, so one observation is all there is;
    - the enforcement gateway keeps running during learning, so
      reconnaissance inside the window is still detected and quarantined.

  Topic granularity ("how broad? granular?")
    - TOPIC_GRANULARITY = exact | auto | namespace (topic_model.generalise).

  What messages fit ("what messages fit?")
    - profiles store the mean and standard deviation of publish interval and
      payload size. Once a device is active, an allowed message whose size
      falls outside the learned band, or a publish burst well above the
      learned rate, raises an advisory `profile_deviation` event. Advisory
      only: enforcement and quarantine stay with the enforcement gateway,
      which is unchanged.

  Updates / re-learning ("how often are system updates?")
    - periodic: RELEARN_INTERVAL_SECONDS (0 = off);
    - on demand: scripts/relearn.(sh|ps1) <device|all> drops a request file
      into CONTROL_DIR;
    - a re-learn affects ONE device: it goes back to namespace-confined
      access, is observed for a fresh window, then gets a new profile
      version (the old one is archived in profiles/history/) and a
      `profile_updated` event listing the topics added/removed;
    - quarantined devices are never re-learned, and a device quarantined
      during its window has that re-learn discarded.

  Generic system / clustering ("generalise devices in a radius")
    - after every profile change, devices are clustered by behavioural
      distance (clustering.py) -> shared/analysis/clusters.json;
    - a known device that produced no learnable traffic gets its cluster's
      generic template as a PROVISIONAL policy instead of deny-all, and is
      re-learned automatically.

On restart the engine resumes from the saved profiles instead of
re-learning everything, and never lifts an existing quarantine.
"""
import json
import os
import signal
import statistics
import subprocess
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

import clustering
import db
import policy
import topic_model
from log_parser import MosquittoLogParser, tail_follow

LOG_PATH = os.environ.get("MOSQUITTO_LOG_PATH", "/mosquitto/log/mosquitto.log")
PROFILES_DIR = os.environ.get("PROFILES_DIR", "/shared/profiles")
HISTORY_DIR = os.path.join(PROFILES_DIR, "history")
ANALYSIS_DIR = os.environ.get("ANALYSIS_DIR", "/shared/analysis")
CONTROL_DIR = os.environ.get("CONTROL_DIR", "/shared/control")
DB_PATH = os.environ.get("DB_PATH", "/shared/data/testbed.db")
WINDOW_SECONDS = float(os.environ.get("PROFILE_WINDOW_SECONDS", "90"))
# device_id:device_type,device_id:device_type,...
KNOWN_DEVICES = dict(
    pair.split(":") for pair in os.environ.get(
        "KNOWN_DEVICES", "plug1:smart_plug,camera1:smart_camera,sensor1:temp_humidity_sensor"
    ).split(",") if pair
)

TOPIC_GRANULARITY = os.environ.get("TOPIC_GRANULARITY", "exact").strip().lower()
AUTO_GENERALISE_MIN_SIBLINGS = int(os.environ.get("AUTO_GENERALISE_MIN_SIBLINGS", "3"))
MIN_PUBLISH_OBSERVATIONS = int(os.environ.get("MIN_PUBLISH_OBSERVATIONS", "2"))
RELEARN_INTERVAL_SECONDS = float(os.environ.get("RELEARN_INTERVAL_SECONDS", "0"))
PROVISIONAL_RELEARN_DELAY_SECONDS = float(os.environ.get("PROVISIONAL_RELEARN_DELAY_SECONDS", str(WINDOW_SECONDS)))
MAX_PROVISIONAL_RELEARNS = int(os.environ.get("MAX_PROVISIONAL_RELEARNS", "3"))
DEVIATION_SIGMA = float(os.environ.get("DEVIATION_SIGMA", "3"))
PAYLOAD_MARGIN_BYTES = float(os.environ.get("PAYLOAD_MARGIN_BYTES", "16"))
RATE_WINDOW_SECONDS = float(os.environ.get("RATE_WINDOW_SECONDS", "60"))
RATE_TOLERANCE = float(os.environ.get("RATE_TOLERANCE", "3"))
ADVISORY_COOLDOWN_SECONDS = float(os.environ.get("ADVISORY_COOLDOWN_SECONDS", "60"))
CONTROL_POLL_SECONDS = 2.0


def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def parse_iso(value, default):
    try:
        return datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError):
        return default


def reload_broker():
    """
    Best-effort SIGHUP to a local mosquitto process. In Docker the broker runs
    in its own container, where mosquitto/entrypoint.sh watches acl.conf and
    reloads itself, so failing here is expected and harmless.
    """
    try:
        out = subprocess.check_output(["pgrep", "-f", "mosquitto -c"], stderr=subprocess.DEVNULL).decode().split()
        for pid in out:
            os.kill(int(pid), signal.SIGHUP)
        return True
    except Exception:
        return False


def _write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def _round(value, ndigits=2):
    return None if value is None else round(value, ndigits)


class LearningSession:
    """Traffic observed for ONE device during one learning window."""

    def __init__(self, device_id, start, duration, reason):
        self.device_id = device_id
        self.start = start
        self.end = start + duration
        self.reason = reason
        self.stats = {}     # topic -> {"directions", "count", "pub_count", "bytes", "arrivals"}
        self.excluded = {}  # topic -> {"directions", "count", "reason"}

    def record(self, direction, topic, nbytes, now):
        """Record one allowed message. Returns the exclusion reason the FIRST time a topic is excluded."""
        reason = topic_model.exclusion_reason(self.device_id, topic)
        if reason:
            first = topic not in self.excluded
            entry = self.excluded.setdefault(topic, {"directions": set(), "count": 0, "reason": reason})
            entry["directions"].add(direction)
            entry["count"] += 1
            return reason if first else None

        s = self.stats.setdefault(topic, {"directions": set(), "count": 0, "pub_count": 0, "bytes": [], "arrivals": []})
        s["directions"].add(direction)
        s["count"] += 1
        if direction == "pub":
            s["pub_count"] += 1
            if nbytes is not None:
                s["bytes"].append(nbytes)
            s["arrivals"].append(now)
        return None


def build_profile(session, device_type, version, window_end, min_publish_observations=None,
                  granularity=None, min_siblings=None, previous=None, live_subscriptions=()):
    """
    Subscriptions are carried forward into a re-learned profile: an MQTT
    client subscribes once per connection, so a device that stayed connected
    will not re-send SUBSCRIBE during the new window, yet the broker still
    holds that subscription (and Mosquitto does not log UNSUBSCRIBEs we could
    use to notice it going away). Two sources are used:
      * `live_subscriptions` - topics the device subscribed to on its current
        connection(s), tracked from the log even outside learning windows
        (covers a device that connected while on a provisional policy);
      * `previous` - the device's current observed profile (covers a
        profiling-engine restart, when live tracking starts empty).
    Carried topics still go through the learning-phase exclusion rules.
    """
    min_pub = MIN_PUBLISH_OBSERVATIONS if min_publish_observations is None else min_publish_observations
    granularity = TOPIC_GRANULARITY if granularity is None else granularity
    if granularity not in topic_model.GRANULARITY_MODES:
        granularity = "exact"
    min_siblings = AUTO_GENERALISE_MIN_SIBLINGS if min_siblings is None else min_siblings

    excluded = [
        {"topic": t, "directions": sorted(e["directions"]), "count": e["count"], "reason": e["reason"]}
        for t, e in session.excluded.items()
    ]
    topics = {}
    for topic, s in sorted(session.stats.items()):
        directions = set(s["directions"])
        if "pub" in directions and s["pub_count"] < min_pub:
            directions.discard("pub")
            excluded.append({
                "topic": topic, "directions": ["pub"], "count": s["pub_count"],
                "reason": f"published only {s['pub_count']}x during learning (< MIN_PUBLISH_OBSERVATIONS={min_pub})",
            })
        if not directions:
            continue
        has_pub = "pub" in directions
        arrivals = s["arrivals"] if has_pub else []
        intervals = [b - a for a, b in zip(arrivals, arrivals[1:])]
        payload = s["bytes"] if has_pub else []
        topics[topic] = {
            "directions": sorted(directions),
            "message_count": s["count"],
            "avg_interval_seconds": _round(statistics.mean(intervals)) if intervals else None,
            "interval_stdev_seconds": _round(statistics.pstdev(intervals)) if intervals else None,
            "payload_bytes_min": min(payload) if payload else None,
            "payload_bytes_max": max(payload) if payload else None,
            "payload_bytes_avg": _round(statistics.mean(payload), 1) if payload else None,
            "payload_bytes_stdev": _round(statistics.pstdev(payload), 1) if payload else None,
        }

    carry = set(live_subscriptions)
    if previous and not previous.get("provisional"):
        carry |= {t for t, v in previous.get("topics", {}).items() if "sub" in v.get("directions", [])}
    if carry:
        for topic in sorted(carry):
            if topic_model.exclusion_reason(session.device_id, topic):
                continue
            if topic in topics:
                if "sub" not in topics[topic]["directions"]:
                    topics[topic]["directions"] = sorted(set(topics[topic]["directions"]) | {"sub"})
                    topics[topic]["carried_forward_sub"] = True
            else:
                topics[topic] = {
                    "directions": ["sub"], "message_count": 0,
                    "avg_interval_seconds": None, "interval_stdev_seconds": None,
                    "payload_bytes_min": None, "payload_bytes_max": None,
                    "payload_bytes_avg": None, "payload_bytes_stdev": None,
                    "carried_forward_sub": True,
                }
        topics = dict(sorted(topics.items()))

    excluded.sort(key=lambda e: (e["topic"], e["reason"]))
    return {
        "device_id": session.device_id,
        "device_type": device_type,
        "profile_version": version,
        "source": "observed",
        "provisional": False,
        "learning_reason": session.reason,
        "observation_window_start": iso(session.start),
        "observation_window_end": iso(window_end),
        "granularity": granularity,
        "min_publish_observations": min_pub,
        "topics": topics,
        "acl_topics": topic_model.generalise(
            session.device_id, {t: v["directions"] for t, v in topics.items()}, granularity, min_siblings),
        "excluded_topics": excluded,
        "needs_review": bool(excluded),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


class Profiler:
    def __init__(self, conn, known_devices, window_seconds=None, reload_fn=reload_broker):
        self.conn = conn
        self.known = dict(known_devices)
        self.window = WINDOW_SECONDS if window_seconds is None else window_seconds
        self.reload_fn = reload_fn

        # tunables (instance copies so tests can override them)
        self.granularity = TOPIC_GRANULARITY
        self.min_siblings = AUTO_GENERALISE_MIN_SIBLINGS
        self.min_publish_observations = MIN_PUBLISH_OBSERVATIONS
        self.relearn_interval = RELEARN_INTERVAL_SECONDS
        self.provisional_delay = PROVISIONAL_RELEARN_DELAY_SECONDS
        self.max_provisional_relearns = MAX_PROVISIONAL_RELEARNS

        self.sessions = {}                 # device_id -> LearningSession
        self.profiles = {}                 # device_id -> current profile
        self.profile_time = {}             # device_id -> when the current profile was made
        self.provisional_due = {}          # device_id -> when to re-learn a provisional profile
        self.provisional_attempts = defaultdict(int)
        self.clusters = None
        self.rate_windows = defaultdict(deque)
        self.live_subs = defaultdict(set)  # (device_id, client_id) -> topics subscribed on that connection
        self.last_advisory = {}
        self.last_control_poll = float("-inf")
        self.initial_policy_logged = False

    # ------------------------------------------------------------------ startup
    def start(self, now):
        for d in (PROFILES_DIR, HISTORY_DIR, ANALYSIS_DIR, CONTROL_DIR):
            os.makedirs(d, exist_ok=True)
        statuses = db.get_device_statuses(self.conn)
        existing = policy.load_profiles()

        resumed = []
        for device_id, device_type in self.known.items():
            status = statuses.get(device_id)
            if status == "quarantined" or (device_id in existing and status == "active"):
                db.upsert_device(self.conn, device_id, device_type=device_type)
                if device_id in existing:
                    profile = existing[device_id]
                    self.profiles[device_id] = profile
                    self.profile_time[device_id] = parse_iso(profile.get("generated_at"), now)
                    if profile.get("provisional") and status == "active":
                        self.provisional_due[device_id] = now + self.provisional_delay
                resumed.append(f"{device_id}({status})")
            else:
                self._open_session(device_id, now, "initial learning")

        if resumed:
            self.initial_policy_logged = True
            print(f"[profiler] resumed saved state for: {', '.join(resumed)}", flush=True)
        if self.profiles:
            self._recluster(log=False)
        self._sync_policy()
        if self.sessions:
            print(f"[profiler] learning {sorted(self.sessions)} for {self.window:.0f}s "
                  f"(granularity={self.granularity}, min publish observations={self.min_publish_observations})",
                  flush=True)

    # ------------------------------------------------------------------ traffic
    def handle_event(self, ev, now):
        if ev.kind == "connect":
            if ev.username:
                self.live_subs[(ev.username, ev.client_id)] = set()  # fresh connection, no subscriptions yet
            return
        if ev.kind == "disconnect":
            for key in [k for k in self.live_subs if k[1] == ev.client_id]:
                del self.live_subs[key]
            return

        device_id = ev.username
        if not device_id:
            return

        if ev.kind == "publish":
            db.upsert_device(self.conn, device_id)
            db.log_traffic(self.conn, device_id, ev.topic, "pub", ev.nbytes, bool(ev.allowed))
            if not ev.allowed:
                return  # denied traffic is never learned; the enforcement gateway reacts to it
            session = self.sessions.get(device_id)
            if session:
                self._learn(session, "pub", ev.topic, ev.nbytes, now)
            elif device_id in self.profiles:
                self.check_message_fit(device_id, ev.topic, ev.nbytes, now)

        elif ev.kind == "subscribe":
            db.upsert_device(self.conn, device_id)
            db.log_traffic(self.conn, device_id, ev.topic, "sub", None, True)
            self.live_subs[(device_id, ev.client_id)].add(ev.topic)
            session = self.sessions.get(device_id)
            if session:
                self._learn(session, "sub", ev.topic, None, now)

    def _learn(self, session, direction, topic, nbytes, now):
        reason = session.record(direction, topic, nbytes, now)
        if reason:
            db.log_event(self.conn, session.device_id, "learning_anomaly", topic=topic,
                         detail=f"not learned ({direction}): {reason}")

    # ----------------------------------------------------------- message fit
    def check_message_fit(self, device_id, topic, nbytes, now):
        """Advisory check of an allowed message against the learned profile (never blocks)."""
        profile = self.profiles[device_id]
        if profile.get("provisional"):
            return  # stats borrowed from other devices; don't judge against them
        t = profile.get("topics", {}).get(topic)
        if t is None:
            self._advise(device_id, topic, "unprofiled", now,
                         "allowed by a generalised rule but never observed during learning")
            return
        if "pub" not in t.get("directions", []):
            return

        avg = t.get("payload_bytes_avg")
        if nbytes is not None and avg is not None:
            sd = t.get("payload_bytes_stdev") or 0.0
            margin = max(PAYLOAD_MARGIN_BYTES, 0.1 * avg)
            low = min(t.get("payload_bytes_min", avg), avg - DEVIATION_SIGMA * sd) - margin
            high = max(t.get("payload_bytes_max", avg), avg + DEVIATION_SIGMA * sd) + margin
            if not low <= nbytes <= high:
                self._advise(device_id, topic, "payload", now,
                             f"payload {nbytes} B outside learned band {max(0, low):.0f}-{high:.0f} B "
                             f"(learned mean {avg} B)")

        interval = t.get("avg_interval_seconds")
        if interval:
            dq = self.rate_windows[(device_id, topic)]
            dq.append(now)
            while dq and now - dq[0] > RATE_WINDOW_SECONDS:
                dq.popleft()
            expected = RATE_WINDOW_SECONDS / interval
            if len(dq) > max(expected * RATE_TOLERANCE, expected + 3):
                self._advise(device_id, topic, "rate", now,
                             f"{len(dq)} messages in {RATE_WINDOW_SECONDS:.0f}s vs ~{expected:.1f} expected "
                             f"(learned interval {interval}s)")

    def _advise(self, device_id, topic, kind, now, detail):
        key = (device_id, topic, kind)
        if now - self.last_advisory.get(key, float("-inf")) < ADVISORY_COOLDOWN_SECONDS:
            return
        self.last_advisory[key] = now
        db.log_event(self.conn, device_id, "profile_deviation", topic=topic, detail=f"[advisory] {detail}")

    # ------------------------------------------------------------------ timers
    def tick(self, now):
        if any(now >= s.end for s in self.sessions.values()):
            self._finalize_due(now)

        if now - self.last_control_poll >= CONTROL_POLL_SECONDS:
            self.last_control_poll = now
            self._poll_control(now)

        if self.relearn_interval > 0:
            for device_id in sorted(self.profiles):
                if device_id in self.sessions:
                    continue
                if now - self.profile_time.get(device_id, now) >= self.relearn_interval:
                    self.start_relearn(device_id, f"scheduled re-learn (every {self.relearn_interval:.0f}s)", now)

        for device_id, due in sorted(self.provisional_due.items()):
            if now >= due:
                self.start_relearn(device_id, "provisional policy - re-learning from the device's own traffic", now)

    def _poll_control(self, now):
        try:
            names = sorted(os.listdir(CONTROL_DIR))
        except FileNotFoundError:
            return
        for name in names:
            if not (name.startswith("relearn-") and name.endswith(".req")):
                continue
            try:
                os.remove(os.path.join(CONTROL_DIR, name))
            except OSError:
                pass
            target = name[len("relearn-"):-len(".req")]
            targets = sorted(self.known) if target == "all" else [target]
            for device_id in targets:
                self.start_relearn(device_id, "manual re-learn request", now)

    # -------------------------------------------------------------- re-learning
    def start_relearn(self, device_id, reason, now):
        self.provisional_due.pop(device_id, None)
        if device_id not in self.known:
            print(f"[profiler] ignoring re-learn for unknown device {device_id!r}", flush=True)
            return False
        if device_id in self.sessions:
            return False
        if device_id in db.get_quarantined_ids(self.conn):
            db.log_event(self.conn, device_id, "relearn_refused",
                         detail=f"{reason}: device is quarantined - release it before re-learning")
            self.profile_time[device_id] = now  # don't retry the schedule every tick
            return False
        self._open_session(device_id, now, reason)
        db.log_event(self.conn, device_id, "relearn_started",
                     detail=f"{reason}; confined to its own namespace for {self.window:.0f}s")
        self._sync_policy()
        print(f"[profiler] re-learning {device_id}: {reason}", flush=True)
        return True

    def live_subscriptions(self, device_id):
        topics = set()
        for (d, _client), subs in self.live_subs.items():
            if d == device_id:
                topics |= subs
        return topics

    def _open_session(self, device_id, now, reason):
        self.sessions[device_id] = LearningSession(device_id, now, self.window, reason)
        for key in [k for k in self.rate_windows if k[0] == device_id]:
            del self.rate_windows[key]
        db.upsert_device(self.conn, device_id, device_type=self.known.get(device_id), status="learning")

    def _finalize_due(self, now):
        due = sorted(d for d, s in self.sessions.items() if now >= s.end)
        quarantined = db.get_quarantined_ids(self.conn)
        empty = []

        for device_id in due:
            session = self.sessions.pop(device_id)
            device_type = self.known.get(device_id, "unknown")
            if device_id in quarantined:
                db.log_event(self.conn, device_id, "relearn_discarded",
                             detail="device was quarantined during its learning window; profile not changed")
                continue

            old = self.profiles.get(device_id)
            version = old.get("profile_version", 1) + 1 if old else 1
            profile = build_profile(session, device_type, version, now, self.min_publish_observations,
                                    self.granularity, self.min_siblings, previous=old,
                                    live_subscriptions=self.live_subscriptions(device_id))

            if not any(not t.get("carried_forward_sub") for t in profile["topics"].values()):
                if old and not old.get("provisional"):
                    db.log_event(self.conn, device_id, "relearn_inconclusive",
                                 detail=f"no learnable traffic in the new window; keeping profile "
                                        f"v{old.get('profile_version', 1)}")
                    db.upsert_device(self.conn, device_id, status="active")
                    self.profile_time[device_id] = now
                else:
                    empty.append((device_id, profile))
                continue

            self._save_profile(device_id, profile, old, now)
            self._log_profile_change(device_id, profile, old)
            self.provisional_attempts.pop(device_id, None)
            db.upsert_device(self.conn, device_id, status="active")

        self._recluster()

        for device_id, observed in empty:
            self._apply_provisional(device_id, observed, now)

        self._sync_policy()
        if not self.initial_policy_logged:
            db.log_event(self.conn, None, "policy_generated", detail="initial ACL generated from learned profiles")
            self.initial_policy_logged = True
        else:
            db.log_event(self.conn, None, "policy_generated", detail=f"ACL regenerated after learning: {', '.join(due)}")
        print(f"[profiler] learning finished for {due}; policy applied", flush=True)

    def _apply_provisional(self, device_id, observed, now):
        device_type = self.known.get(device_id, "unknown")
        old = self.profiles.get(device_id)
        self.provisional_attempts[device_id] += 1
        attempts = self.provisional_attempts[device_id]

        cluster = clustering.template_for_type(self.clusters, device_type)
        if cluster and cluster["template"]["topics"]:
            profile = clustering.instantiate_template(
                cluster, device_id, device_type, observed["profile_version"], self.granularity, self.min_siblings)
            profile["excluded_topics"] = observed["excluded_topics"]
            detail = (f"no learnable traffic observed; provisional policy from cluster {cluster['cluster_id']} "
                      f"template ({len(profile['topics'])} topic(s))")
        else:
            profile = dict(observed, provisional=True, source="none", needs_review=True)
            detail = "no learnable traffic observed and no matching cluster template -> deny-all"

        if attempts <= self.max_provisional_relearns:
            self.provisional_due[device_id] = now + self.provisional_delay
            detail += f"; automatic re-learn in {self.provisional_delay:.0f}s (attempt {attempts}/{self.max_provisional_relearns})"
        else:
            detail += "; automatic re-learn limit reached - use scripts/relearn to retry"

        self._save_profile(device_id, profile, old, now)
        db.upsert_device(self.conn, device_id, status="active")
        db.log_event(self.conn, device_id, "provisional_policy", detail=detail)

    def _save_profile(self, device_id, profile, old, now):
        if old:
            _write_json(os.path.join(HISTORY_DIR, f"{device_id}.v{old.get('profile_version', 1)}.json"), old)
        _write_json(os.path.join(PROFILES_DIR, f"{device_id}.json"), profile)
        self.profiles[device_id] = profile
        self.profile_time[device_id] = now

    def _log_profile_change(self, device_id, profile, old):
        n_rules = len(profile["acl_topics"])
        summary = f"granularity {profile['granularity']}, {n_rules} ACL rule(s)"
        if old is None or old.get("provisional"):
            event = "profile_generated"
            detail = f"{len(profile['topics'])} topic(s) learned (v{profile['profile_version']}, {summary})"
            if old is not None:
                detail += "; replaces provisional policy"
        else:
            event = "profile_updated"
            added = sorted(set(profile["topics"]) - set(old.get("topics", {})))
            removed = sorted(set(old.get("topics", {})) - set(profile["topics"]))
            detail = (f"v{old.get('profile_version', 1)} -> v{profile['profile_version']}: "
                      f"+{len(added)} {added} / -{len(removed)} {removed} ({summary})")
        if profile["excluded_topics"]:
            detail += f"; {len(profile['excluded_topics'])} item(s) excluded - needs review"
        db.log_event(self.conn, device_id, event, detail=detail)

    # -------------------------------------------------------------- clustering
    def _recluster(self, log=True):
        observed = {d: p for d, p in self.profiles.items() if p.get("topics") and not p.get("provisional")}
        self.clusters = clustering.cluster_profiles(observed)
        _write_json(os.path.join(ANALYSIS_DIR, "clusters.json"), self.clusters)
        if not log:
            return
        summary = "; ".join(f"{c['cluster_id']}={'+'.join(c['members'])}" for c in self.clusters["clusters"])
        db.log_event(self.conn, None, "clusters_updated",
                     detail=f"{len(self.clusters['clusters'])} behavioural cluster(s) within radius "
                            f"{self.clusters['radius']}: {summary or 'none'}")
        for c in self.clusters["clusters"]:
            if not c["type_consistent"]:
                db.log_event(self.conn, None, "cluster_review",
                             detail=f"{c['cluster_id']} groups different declared types {c['device_types']} "
                                    f"- they behave alike; check the declared types")
        for device_type, cids in self.clusters["type_splits"].items():
            db.log_event(self.conn, None, "cluster_review",
                         detail=f"declared type {device_type} is split across {cids} "
                                f"- same type, different behaviour; worth reviewing")

    # ------------------------------------------------------------------ policy
    def _sync_policy(self):
        quarantined = db.get_quarantined_ids(self.conn)
        learning = set(self.sessions) - quarantined
        policy.write_learning_ids(learning)  # written first so the enforcer's own ACL rewrites see it
        policy.generate_acl(profiles=dict(self.profiles), quarantined_ids=quarantined, learning_ids=learning)
        self.reload_fn()


def main():
    conn = db.connect(DB_PATH)
    profiler = Profiler(conn, KNOWN_DEVICES)
    profiler.start(time.time())

    parser = MosquittoLogParser()
    for line in tail_follow(LOG_PATH):
        now = time.time()
        if line:  # tail_follow yields "" when idle; don't let that interrupt a SUBSCRIBE block
            for ev in parser.feed_line(line):
                profiler.handle_event(ev, now)
        profiler.tick(now)


if __name__ == "__main__":
    main()
