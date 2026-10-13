#!/usr/bin/env python3
"""
Offline tests for the profiling engine changes made after the mid-semester
review. Stdlib only - no Docker, broker or MQTT library needed. They drive
the Profiler with simulated broker-log events and a fake clock.

Run from the repo root:   python -m unittest discover -s tests -v
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = tempfile.mkdtemp(prefix="iot-profiler-test-")
os.environ.update({
    "PROFILES_DIR": os.path.join(ROOT, "profiles"),
    "ANALYSIS_DIR": os.path.join(ROOT, "analysis"),
    "CONTROL_DIR": os.path.join(ROOT, "control"),
    "LEARNING_STATE_PATH": os.path.join(ROOT, "control", "learning_state.json"),
    "ACL_OUTPUT_PATH": os.path.join(ROOT, "acl.conf"),
    "NFT_NOTES_PATH": os.path.join(ROOT, "profiles", "network_layer_rules.nft.txt"),
    "PROFILE_WINDOW_SECONDS": "180",
})
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "profiling-engine"))

import clustering   # noqa: E402
import db           # noqa: E402
import policy       # noqa: E402
import profiler     # noqa: E402
import topic_model  # noqa: E402
from log_parser import LogEvent, MosquittoLogParser  # noqa: E402

WINDOW = 180
KNOWN = {
    "plug1": "smart_plug", "plug2": "smart_plug", "camera1": "smart_camera",
    "sensor1": "temp_humidity_sensor", "sensor2": "temp_humidity_sensor",
}
# subtopic -> (interval seconds, payload bytes), mirroring devices/simulate_device.py
SCHEDULES = {
    "smart_plug": {"status": (15, 62), "heartbeat": (30, 48)},
    "smart_camera": {"motion": (8, 55), "snapshot_meta": (20, 92), "heartbeat": (30, 48)},
    "temp_humidity_sensor": {"reading": (10, 74), "heartbeat": (60, 48)},
}


def pub(device, topic, nbytes, allowed=True):
    return LogEvent("publish", device, username=device, topic=topic, nbytes=nbytes, allowed=allowed)


def sub(device, topic):
    return LogEvent("subscribe", device, username=device, topic=topic)


def simulate(p, devices, start, seconds, skip=(), subscribe=True):
    """Feed normal device traffic for `seconds`, ticking every second."""
    for dt in range(seconds):
        now = start + dt
        for d in devices:
            if d in skip:
                continue
            if dt == 0 and subscribe:
                p.handle_event(sub(d, f"devices/{d}/cmd"), now)
            for subtopic, (interval, size) in SCHEDULES[KNOWN[d]].items():
                if dt % interval == 0:
                    p.handle_event(pub(d, f"devices/{d}/{subtopic}", size + (dt % 3)), now)
        p.tick(now)
    return start + seconds


class Base(unittest.TestCase):
    def setUp(self):
        for d in ("profiles", "analysis", "control"):
            shutil.rmtree(os.path.join(ROOT, d), ignore_errors=True)
        for f in ("acl.conf", "test.db", "test.db-wal", "test.db-shm"):
            try:
                os.remove(os.path.join(ROOT, f))
            except FileNotFoundError:
                pass
        self.conn = db.connect(os.path.join(ROOT, "test.db"))
        self.p = profiler.Profiler(self.conn, KNOWN, window_seconds=WINDOW, reload_fn=lambda: None)

    def tearDown(self):
        self.conn.close()

    def events(self, event_type=None):
        q = "SELECT device_id, event_type, topic, detail FROM security_events"
        rows = self.conn.execute(q + (" WHERE event_type=?" if event_type else ""),
                                 (event_type,) if event_type else ()).fetchall()
        return [dict(zip(("device_id", "event_type", "topic", "detail"), r)) for r in rows]

    def acl(self):
        with open(os.environ["ACL_OUTPUT_PATH"]) as f:
            return f.read()

    def status(self, device):
        return db.get_device_statuses(self.conn).get(device)

    def run_initial_learning(self, skip=()):
        self.p.start(0)
        return simulate(self.p, KNOWN, 0, WINDOW + 2, skip=skip)


class TopicModelTests(unittest.TestCase):
    def test_exclusion_rules(self):
        self.assertIsNone(topic_model.exclusion_reason("plug1", "devices/plug1/status"))
        self.assertIn("$SYS", topic_model.exclusion_reason("plug1", "$SYS/broker/clients"))
        self.assertIn("wildcard", topic_model.exclusion_reason("plug1", "devices/plug1/#"))
        self.assertIn("namespace", topic_model.exclusion_reason("plug1", "devices/camera1/motion"))

    def test_granularity_modes(self):
        topics = {"devices/c1/a": ["pub"], "devices/c1/b": ["pub"], "devices/c1/c": ["pub"], "devices/c1/cmd": ["sub"]}
        self.assertEqual(set(topic_model.generalise("c1", topics, "exact")), set(topics))
        auto = topic_model.generalise("c1", topics, "auto", min_siblings=3)
        self.assertEqual(auto["devices/c1/+"]["directions"], ["pub"])
        self.assertEqual(auto["devices/c1/cmd"]["directions"], ["sub"])
        ns = topic_model.generalise("c1", topics, "namespace")
        self.assertEqual(list(ns), ["devices/c1/#"])
        self.assertEqual(ns["devices/c1/#"]["directions"], ["pub", "sub"])

    def test_auto_never_widens_beyond_namespace(self):
        # three siblings directly under "devices" must NOT become devices/+
        out = topic_model.generalise("x", {"devices/a": ["pub"], "devices/b": ["pub"], "devices/c": ["pub"]}, "auto", 3)
        self.assertNotIn("devices/+", out)


class LearningPhaseTests(Base):
    def test_initial_learning_and_policy(self):
        self.run_initial_learning()
        for d in KNOWN:
            self.assertEqual(self.status(d), "active")
        cam = policy.load_profiles()["camera1"]
        self.assertEqual(len(cam["topics"]), 4)          # motion, snapshot_meta, heartbeat, cmd (matches the report)
        self.assertEqual(cam["profile_version"], 1)
        self.assertIsNotNone(cam["topics"]["devices/camera1/motion"]["interval_stdev_seconds"])
        acl = self.acl()
        self.assertIn("topic write devices/plug1/status", acl)
        self.assertIn("topic read devices/plug1/cmd", acl)
        self.assertNotIn("(re)learning", acl)

    def test_poisoning_and_one_off_topics_are_not_learned(self):
        self.p.start(0)
        self.p.handle_event(sub("sensor1", "devices/camera1/#"), 5)       # wildcard + other namespace
        self.p.handle_event(sub("sensor1", "$SYS/broker/clients"), 6)     # system topic
        self.p.handle_event(sub("sensor1", "devices/plug1/cmd"), 7)       # other device's namespace
        self.p.handle_event(pub("sensor1", "devices/sensor1/debug", 30), 8)  # one-off publish
        simulate(self.p, KNOWN, 10, WINDOW)
        prof = policy.load_profiles()["sensor1"]
        learned = set(prof["topics"])
        self.assertEqual(learned, {"devices/sensor1/reading", "devices/sensor1/heartbeat", "devices/sensor1/cmd"})
        self.assertTrue(prof["needs_review"])
        excluded = {e["topic"] for e in prof["excluded_topics"]}
        self.assertEqual(excluded, {"devices/camera1/#", "$SYS/broker/clients", "devices/plug1/cmd",
                                    "devices/sensor1/debug"})
        self.assertEqual(len(self.events("learning_anomaly")), 3)
        acl = self.acl()
        self.assertNotIn("devices/camera1/#", acl)
        self.assertNotIn("devices/sensor1/debug", acl)

    def test_subscriptions_seen_once_are_still_learned(self):
        self.run_initial_learning()
        self.assertIn("devices/plug1/cmd", policy.load_profiles()["plug1"]["topics"])


class ClusteringTests(Base):
    def test_same_type_devices_cluster_together(self):
        self.run_initial_learning()
        with open(os.path.join(os.environ["ANALYSIS_DIR"], "clusters.json")) as f:
            doc = json.load(f)
        groups = sorted(sorted(c["members"]) for c in doc["clusters"])
        self.assertEqual(groups, [["camera1"], ["plug1", "plug2"], ["sensor1", "sensor2"]])
        self.assertTrue(all(c["type_consistent"] for c in doc["clusters"]))
        self.assertLess(doc["pairwise_distances"]["plug1|plug2"], 0.1)
        self.assertGreater(doc["pairwise_distances"]["plug1|sensor1"], doc["radius"])
        self.assertEqual(len(self.events("clusters_updated")), 1)

    def test_bigger_radius_merges_more(self):
        self.run_initial_learning()
        doc = clustering.cluster_profiles(policy.load_profiles(), radius=1.0)
        self.assertEqual(len(doc["clusters"]), 1)

    def test_silent_device_gets_provisional_template_then_relearns(self):
        self.p.provisional_delay = 30
        end = self.run_initial_learning(skip={"plug2"})
        prof = policy.load_profiles()["plug2"]
        self.assertTrue(prof["provisional"])
        self.assertEqual(prof["source"], "cluster_template")
        self.assertIn("devices/plug2/status", prof["topics"])
        self.assertIn("PROVISIONAL", self.acl())
        self.assertIn("topic write devices/plug2/status", self.acl())
        self.assertEqual(len(self.events("provisional_policy")), 1)
        # the scheduled re-learn kicks in after the delay, and real traffic replaces the template
        end = simulate(self.p, KNOWN, end, 31)
        self.assertEqual(self.status("plug2"), "learning")
        simulate(self.p, KNOWN, end, WINDOW + 2)
        prof = policy.load_profiles()["plug2"]
        self.assertFalse(prof["provisional"])
        self.assertEqual(prof["source"], "observed")
        self.assertEqual(prof["profile_version"], 2)


class MessageFitTests(Base):
    def test_payload_and_rate_deviations_are_advisory(self):
        end = self.run_initial_learning()
        self.p.handle_event(pub("plug1", "devices/plug1/status", 900), end)       # way bigger than learned
        self.p.handle_event(pub("plug1", "devices/plug1/status", 905), end + 1)   # cooldown -> no 2nd event
        for i in range(20):                                                       # burst: ~4/min expected
            self.p.handle_event(pub("camera1", "devices/camera1/snapshot_meta", 92), end + 2 + i * 0.5)
        dev = self.events("profile_deviation")
        kinds = [(r["device_id"], r["detail"].split(" ")[1]) for r in dev]
        self.assertIn(("plug1", "payload"), kinds)
        self.assertEqual(sum(1 for k in kinds if k == ("plug1", "payload")), 1)
        self.assertTrue(any(r["device_id"] == "camera1" and "messages in" in r["detail"] for r in dev))
        # advisory only: nobody got quarantined by the profiler
        self.assertNotIn("quarantined", db.get_device_statuses(self.conn).values())

    def test_normal_traffic_raises_no_deviation(self):
        end = self.run_initial_learning()
        simulate(self.p, KNOWN, end, 300)
        self.assertEqual(self.events("profile_deviation"), [])


class RelearnTests(Base):
    def test_manual_relearn_versions_profile_and_reports_diff(self):
        end = self.run_initial_learning()
        open(os.path.join(os.environ["CONTROL_DIR"], "relearn-plug1.req"), "w").close()
        self.p.tick(end + 5)
        self.assertEqual(self.status("plug1"), "learning")
        acl = self.acl()
        self.assertIn("topic readwrite devices/plug1/#", acl)              # plug1 confined to its namespace
        self.assertIn("topic write devices/camera1/motion", acl)            # others keep their policy
        # new firmware adds a topic during the re-learn window
        now = end + 5
        for i in range(0, WINDOW + 2):
            if i % 20 == 0:
                self.p.handle_event(pub("plug1", "devices/plug1/energy_kwh", 40), now + i)
        # devices stay connected, so they do NOT re-send SUBSCRIBE during the re-learn window
        simulate(self.p, KNOWN, now, WINDOW + 2, subscribe=False)
        prof = policy.load_profiles()["plug1"]
        self.assertEqual(prof["profile_version"], 2)
        self.assertTrue(prof["topics"]["devices/plug1/cmd"]["carried_forward_sub"])   # cmd not lost
        self.assertIn("topic read devices/plug1/cmd", self.acl())
        self.assertIn("devices/plug1/energy_kwh", prof["topics"])
        self.assertTrue(os.path.exists(os.path.join(os.environ["PROFILES_DIR"], "history", "plug1.v1.json")))
        upd = self.events("profile_updated")
        self.assertEqual(len(upd), 1)
        self.assertIn("+1 ['devices/plug1/energy_kwh'] / -0 []", upd[0]["detail"])
        self.assertIn("topic write devices/plug1/energy_kwh", self.acl())

    def test_device_connecting_while_provisional_keeps_cmd_after_relearn(self):
        self.p.provisional_delay = 30
        end = self.run_initial_learning(skip={"plug2"})          # plug2 offline -> provisional template
        self.assertTrue(policy.load_profiles()["plug2"]["provisional"])
        # plug2 comes online while provisional: connects + subscribes OUTSIDE any learning window
        self.p.handle_event(LogEvent("connect", "plug2", username="plug2"), end)
        self.p.handle_event(sub("plug2", "devices/plug2/cmd"), end)
        end = simulate(self.p, KNOWN, end + 1, 31, subscribe=False)   # automatic re-learn starts
        self.assertEqual(self.status("plug2"), "learning")
        simulate(self.p, KNOWN, end, WINDOW + 2, subscribe=False)     # no re-SUBSCRIBE in the window
        prof = policy.load_profiles()["plug2"]
        self.assertFalse(prof["provisional"])
        self.assertIn("devices/plug2/cmd", prof["topics"])
        self.assertIn("topic read devices/plug2/cmd", self.acl())

    def test_disconnect_clears_live_subscriptions(self):
        self.p.handle_event(LogEvent("connect", "plug1", username="plug1"), 0)
        self.p.handle_event(sub("plug1", "devices/plug1/cmd"), 0)
        self.assertEqual(self.p.live_subscriptions("plug1"), {"devices/plug1/cmd"})
        self.p.handle_event(LogEvent("disconnect", "plug1"), 1)
        self.assertEqual(self.p.live_subscriptions("plug1"), set())

    def test_relearn_of_silent_device_keeps_old_profile(self):
        end = self.run_initial_learning()
        self.p.start_relearn("plug2", "manual", end)
        simulate(self.p, KNOWN, end, WINDOW + 2, skip={"plug2"}, subscribe=False)
        prof = policy.load_profiles()["plug2"]
        self.assertEqual(prof["profile_version"], 1)
        self.assertEqual(self.status("plug2"), "active")
        self.assertEqual(len(self.events("relearn_inconclusive")), 1)

    def test_scheduled_relearn(self):
        self.p.relearn_interval = 400
        end = self.run_initial_learning()
        simulate(self.p, KNOWN, end, 400)
        self.assertGreaterEqual(len(self.events("relearn_started")), 5)

    def test_quarantine_wins_over_relearn(self):
        end = self.run_initial_learning()
        db.upsert_device(self.conn, "sensor1", status="quarantined")      # what the enforcer does
        self.assertFalse(self.p.start_relearn("sensor1", "manual", end))
        self.assertEqual(len(self.events("relearn_refused")), 1)
        # plug1 re-learning, then the ENFORCER (unchanged code path) rewrites the ACL on a quarantine:
        self.p.start_relearn("plug1", "manual", end)
        policy.generate_acl(profiles=policy.load_profiles(), quarantined_ids={"sensor1"})
        acl = self.acl()
        self.assertIn("topic readwrite devices/plug1/#", acl)               # re-learn preserved
        self.assertIn("sensor1: QUARANTINED", acl)
        # plug1 gets quarantined mid re-learn -> re-learn discarded, stays quarantined
        db.upsert_device(self.conn, "plug1", status="quarantined")
        simulate(self.p, KNOWN, end, WINDOW + 2)
        self.assertEqual(self.status("plug1"), "quarantined")
        self.assertEqual(len(self.events("relearn_discarded")), 1)
        self.assertIn("plug1: QUARANTINED", self.acl())

    def test_restart_resumes_without_relearning_or_unquarantining(self):
        self.run_initial_learning()
        db.upsert_device(self.conn, "camera1", status="quarantined")
        p2 = profiler.Profiler(self.conn, KNOWN, window_seconds=WINDOW, reload_fn=lambda: None)
        p2.start(1000)
        self.assertEqual(p2.sessions, {})
        self.assertEqual(self.status("camera1"), "quarantined")
        self.assertIn("camera1: QUARANTINED", self.acl())
        self.assertIn("topic write devices/plug1/status", self.acl())


class GranularityTests(Base):
    def test_auto_granularity_in_generated_acl(self):
        self.p.granularity = "auto"
        self.p.min_siblings = 3
        self.run_initial_learning()
        acl = self.acl()
        self.assertIn("topic write devices/camera1/+", acl)   # motion + snapshot_meta + heartbeat merged
        self.assertIn("topic read devices/camera1/cmd", acl)
        self.assertIn("topic write devices/plug1/status", acl)  # only 2 siblings -> stays exact


class LogParserIntegrationTests(Base):
    def test_real_log_lines_flow_into_profile(self):
        parser = MosquittoLogParser()
        self.p.start(0)
        lines = ["1760000000: New client connected from 172.18.0.5:41234 as plug1 (p2, c1, k30, u'plug1').",
                 "1760000000: Received SUBSCRIBE from plug1",
                 "\tdevices/plug1/cmd (QoS 0)"]
        for i in range(0, WINDOW, 15):
            lines.append(f"1760000000: Received PUBLISH from plug1 (d0, q0, r0, m0, 'devices/plug1/status', ... (62 bytes))")
        for i, line in enumerate(lines):
            for ev in parser.feed_line(line):
                self.p.handle_event(ev, i)
        self.p.tick(WINDOW + 1)
        self.assertEqual(set(policy.load_profiles()["plug1"]["topics"]), {"devices/plug1/cmd", "devices/plug1/status"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
