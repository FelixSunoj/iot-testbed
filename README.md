# Automated IoT Network Behaviour Profiling and Policy Enforcement

31261 Interworking Project — Spring 2026 — Mid-semester progress build.

This is a working prototype of the testbed described in AT2 (§2.1): simulated
MQTT IoT devices, a profiling engine that learns each device's normal
behaviour and turns it into an access-control policy automatically, an
enforcement gateway that detects and quarantines policy violations, and a
dashboard showing all of it live.

## Quick start (Docker required)

```bash
git clone <this folder> && cd iot-testbed        # or just open the folder you were sent
./scripts/setup_credentials.sh                    # one-time: generates MQTT credentials + learning-mode ACL
docker compose up -d --build                       # builds and starts everything
```

> **Upgrading from the mid-semester build?** Run `./scripts/reset.sh` (or
> `.\scripts\reset.ps1`) once — `plug2` and `sensor2` need credentials
> in the password file before they can connect.

Then open **http://localhost:5000** for the dashboard.

By default the profiling engine observes traffic for **180 seconds**
(`PROFILE_WINDOW_SECONDS` in `docker-compose.yml`) before it generates
profiles and switches the broker over to the tightened, per-device policy.
Watch the dashboard's device table — status goes `learning` → `active` once
that happens.

To reset everything back to a clean starting state before a re-run:

```bash
./scripts/reset.sh
```

## What each service does (maps to AT2 §2.1 and the AT2 roles table)

| Service | AT2 role | What it does |
|---|---|---|
| `mosquitto` | Network Architecture & IoT Testbed (Lachlan) | The MQTT broker all devices talk through. Requires authentication; access is controlled entirely by `mosquitto/config/acl.conf`. |
| `plug1`, `plug2`, `camera1`, `sensor1`, `sensor2` | Network Architecture & IoT Testbed (Lachlan) | Simulated MQTT devices (`devices/simulate_device.py`) with distinct, realistic traffic patterns — see "Simulated devices" below. |
| `profiling-engine` | Behaviour Profiling & Policy Generation (Felix) | Observes broker traffic, builds a JSON behavioural profile per device, and **automatically converts it into a Mosquitto ACL** — see "How profile → policy conversion works". |
| `enforcement-gateway` | Security Enforcement & Testing (Filip) | Watches for policy violations and quarantines a device (revokes its ACL) once it crosses a threshold. Also hosts the two attack scripts used to test this. |
| `dashboard` | Software Integration & Dashboard (Subin) | Flask + SQLite web dashboard: device status, live traffic, security events, summary metrics. Backend API under `/api/*`. |

## Simulated devices

Five devices of three types (`devices/simulate_device.py`, parameterised
per container), each type with a different topic set and publish rate so
the profiling engine has genuinely distinct behaviour to learn. `plug2`
and `sensor2` were added after the mid-semester review so the clustering
has same-type devices to group:

- **smart_plug** — `status` every ~15s, `heartbeat` every ~30s, subscribes to `cmd`
- **smart_camera** — `motion` every ~8s, `snapshot_meta` every ~20s, `heartbeat` every ~30s, subscribes to `cmd`
- **temp_humidity_sensor** — `reading` every ~10s, `heartbeat` every ~60s, subscribes to `cmd`

## How profile → policy conversion works

This was the specific point the supervisor flagged as vague in AT2. Concretely
(`profiling-engine/profiler.py` + `profiling-engine/policy.py`):

1. The profiling engine tails the Mosquitto broker log for the observation
   window and, for every **allowed** publish or subscribe, records the topic,
   direction (pub/sub), message count, timing and payload size per device.
   Traffic that must never become a permission (wildcards, `$SYS`, other
   devices' namespaces, one-off publishes) is left out and flagged — see
   "Supervisor feedback (mid-semester) → changes" below.
2. At the end of the window it writes `shared/profiles/<device>.json` — the
   behavioural profile.
3. `policy.py` turns each profile into a Mosquitto ACL block: a topic the
   device only *published to* becomes `topic write <topic>`, a topic it only
   *subscribed to* becomes `topic read <topic>`, and a topic seen in both
   directions becomes `topic readwrite <topic>`. Nothing outside the learned
   rule set is granted. How broad each rule is depends on
   `TOPIC_GRANULARITY` (default `exact` = one rule per observed topic).
4. The new `acl.conf` is written to the shared volume; the mosquitto
   container watches that file (via `inotifywait`, see
   `mosquitto/entrypoint.sh`) and sends itself `SIGHUP` to reload it live,
   without dropping already-connected devices.

The generated policy also has a documentation-only nftables-equivalent
written to `shared/profiles/network_layer_rules.nft.txt` — see "Design
decision: why MQTT ACL and not just nftables" below.

## Supervisor feedback (mid-semester) → changes

Feedback from the mid-semester review and what was changed in the code.
Enforcement was explicitly fine as it was, so `enforcement-gateway/enforcer.py`
is **unchanged**; everything below lives in the profiling engine, the shared
`policy.py`, the dashboard and the scripts.

| Feedback | What the code does now | Where |
|---|---|---|
| *Topics: how broad? granular?* | `TOPIC_GRANULARITY`: `exact` (one rule per observed topic — the mid-sem behaviour, still the default), `auto` (same-direction sibling topics merged into `devices/<id>/+` once `AUTO_GENERALISE_MIN_SIBLINGS` are seen), `namespace` (one `devices/<id>/#` rule). A generated rule can never reach outside the device's own namespace. | `profiling-engine/topic_model.py` |
| *What messages fit?* | Profiles now store the mean **and standard deviation** of publish interval and payload size (not just a count). After learning, an allowed message whose size is outside the learned band (mean ± `DEVIATION_SIGMA`·σ, widened to the observed min/max plus a margin), or a burst above `RATE_TOLERANCE`× the learned rate, raises an **advisory** `profile_deviation` event. Advisory only — it never blocks or quarantines. | `profiler.py` (`check_message_fit`) |
| *How to manage the learning phase?* | Never learned, and raised as `learning_anomaly` events: `$SYS` topics, wildcard subscriptions, and anything outside `devices/<id>/`. A published topic must be seen `MIN_PUBLISH_OBSERVATIONS` times (default 2). Excluded items are listed in the profile (`excluded_topics`) and the profile is flagged `needs_review` (orange "review" badge on the dashboard). The enforcement gateway keeps running during learning, so a scan inside the window is still caught. | `topic_model.py`, `profiler.py` |
| *How often are system updates?* | Per-device **re-learning**: periodic (`RELEARN_INTERVAL_SECONDS`, off by default) or on demand (`./scripts/relearn.sh plug1` / `.\scripts\relearn.ps1 plug1`, or `all`). Only that device goes back to namespace-confined access for one window; the old profile is archived to `shared/profiles/history/<id>.v<N>.json` and a `profile_updated` event lists added/removed topics. Quarantined devices are never re-learned. | `profiler.py`, `scripts/relearn.*` |
| *Could a generic system be introduced? Generalise devices in a radius — proximity, clustering.* | After every profile change, devices are **clustered by behavioural distance** (topic structure + timing + message size, scaled 0–1) using complete-linkage clustering: every pair inside a cluster is within `CLUSTER_RADIUS` (default 0.35). Each cluster gets a **generic template** (`shared/analysis/clusters.json`, dashboard "Behavioural clusters" panel). A known device that sends nothing learnable during its window gets its cluster's template as a **provisional** policy instead of deny-all, and is re-learned automatically. A cluster that mixes declared types, or a type split across clusters, raises a `cluster_review` event. | `profiling-engine/clustering.py` |
| *Centralised device is a good idea* / *Enforcement can stay as is* | Kept: single broker-centred gateway; `enforcer.py` untouched. The shared `policy.py` stays free of project imports so the enforcer image needs no new files, and it preserves any in-progress re-learn when the enforcer rewrites the ACL on a quarantine. | — |

With the default settings, the profiles for the original three devices are
the same as at the mid-semester checkpoint (camera1: 4 topics, plug1 and
sensor1: 3 each).

### New settings (profiling-engine in `docker-compose.yml`)

| Variable | Default | Meaning |
|---|---|---|
| `TOPIC_GRANULARITY` | `exact` | `exact` / `auto` / `namespace` |
| `AUTO_GENERALISE_MIN_SIBLINGS` | `3` | `auto` only: siblings needed before merging into `+` |
| `MIN_PUBLISH_OBSERVATIONS` | `2` | times a published topic must be seen to be learned |
| `RELEARN_INTERVAL_SECONDS` | `0` | periodic re-learn per device (0 = off) |
| `PROVISIONAL_RELEARN_DELAY_SECONDS` / `MAX_PROVISIONAL_RELEARNS` | `180` / `3` | when / how often a template-based device is re-learned |
| `CLUSTER_RADIUS` | `0.35` | max behavioural distance between any two devices in a cluster |
| `CLUSTER_STRUCTURE_WEIGHT` | `0.7` | weight of topic structure vs timing/size in the distance |
| `TEMPLATE_MIN_SHARE` | `0.5` | share of cluster members a topic needs to enter the template |
| `DEVIATION_SIGMA`, `PAYLOAD_MARGIN_BYTES` | `3`, `16` | payload band for the message-fit check |
| `RATE_WINDOW_SECONDS`, `RATE_TOLERANCE` | `60`, `3` | rate check for the message-fit check |
| `ADVISORY_COOLDOWN_SECONDS` | `60` | at most one advisory per device/topic/kind in this time |

### New event types on the dashboard

`learning_anomaly`, `profile_updated`, `relearn_started`, `relearn_refused`,
`relearn_discarded`, `relearn_inconclusive`, `provisional_policy`,
`clusters_updated`, `cluster_review`, `profile_deviation` (advisory events
are shown in orange). Existing types (`profile_generated`,
`policy_generated`, `acl_denied_publish`, `topic_scan_probe`,
`quarantined`) are unchanged.

### Tests

The profiling engine has an offline test suite (stdlib only — no Docker,
broker or MQTT library needed) that drives it with simulated broker traffic:

```bash
python -m unittest discover -s tests -v
```

It covers learning-phase exclusions, granularity modes, clustering of
same-type devices, provisional templates, message-fit advisories (and no
false positives on normal traffic), manual and scheduled re-learning,
quarantine taking priority over re-learning, and resuming after a restart.

## The two attack scenarios (AT2 §2.1 requires at least two)

Run these once the system has finished its learning phase (dashboard shows
devices as `active`):

```bash
# Scenario 1: "establishing an unauthorised outbound connection"
docker compose exec enforcement-gateway python attacks/attack_unauthorized_publish.py \
  --broker mosquitto --device camera1 --password camera1-demo-pass \
  --target-topic "botnet/c2/checkin" --repeat 1

# Scenario 2: "port scanning" (modelled at the MQTT layer as topic reconnaissance)
docker compose exec enforcement-gateway python attacks/attack_topic_scan.py \
  --broker mosquitto --device sensor1 --password sensor1-demo-pass
```

Both scripts connect using a **stolen device credential** (simulating a
compromised device, matching the project's own "lateral movement / botnet"
background motivation) from a second, rogue client ID — the legitimate
device keeps running normally throughout. Watch the dashboard: the
unauthorised-publish attack logs an `acl_denied_publish` event immediately;
the topic-scan attack should get the impersonated device **quarantined**
within a few seconds (3 distinct out-of-namespace topic probes within 15s by
default), after which even that device's own normal topics start getting
denied — its ACL block has been fully revoked.

## Testing notes / design decisions (for the mid-sem report)

These came out of actually building and testing this against a live broker,
not just from the literature — worth citing directly in the report's
"problems identified" / "improvements" sections:

- **Mosquitto does not log denied SUBSCRIBE attempts**, even at debug log
  level — a client subscribing to a topic it has no ACL permission for still
  gets a successful SUBACK, and the broker just silently withholds delivery.
  This means unauthorised *publishes* can be detected directly from the log
  (`Denied PUBLISH` lines), but reconnaissance-style *subscribing* has to be
  detected behaviourally instead (a client subscribing outside its own
  device namespace) — which is what `enforcement-gateway/enforcer.py` does.
  This is exactly the kind of "how do you actually do this" gap the
  literature review's MUD/MUDgee discussion also flags as a general problem
  with observed-behaviour access control.
- **Design decision — why MQTT ACL and not just nftables**: MQTT topics are
  an application-layer (L7) concept with no direct 1:1 mapping to nftables'
  L3/L4 rules, so for this checkpoint the *topic-level* policy is enforced
  by the Mosquitto ACL, and the network layer's job is only to keep devices
  confined to reaching the broker in the first place. `policy.py` documents
  the equivalent host-firewall posture in
  `shared/profiles/network_layer_rules.nft.txt` for completeness, but that
  file is not currently applied — see limitations below.
- **The cold-start / unseen-traffic limitation** the supervisor raised in
  AT2 feedback is real and was reproduced directly: once profiling
  finalises, any topic not observed during the window — even one under the
  device's own namespace — is denied (`devices/plug1/firmware_update` in
  testing, for example). This is the same limitation identified in the
  literature review (Hamza et al., "Clear as MUD"). Since the mid-semester
  review it is *mitigated* rather than solved: a device can be re-learned
  (one device at a time) when its behaviour legitimately changes,
  `TOPIC_GRANULARITY=auto|namespace` trades some restrictiveness for
  tolerance of new topics, and a device with too little traffic gets a
  cluster template instead of deny-all.
- **Learning-phase poisoning (found while acting on the mid-sem feedback).**
  During learning, a device subscribing *outside* its own namespace still
  produces a `Received SUBSCRIBE` log line (Mosquitto only withholds
  delivery), so the original profiler would have learned — and then
  permanently granted — that subscription. The profiler now refuses to
  learn out-of-namespace, wildcard and `$SYS` topics and flags them.
- **Subscriptions are only sent once per connection.** A device that stays
  connected through a re-learn window will not re-send its SUBSCRIBE, so a
  naive re-learn would drop permissions the device still uses (e.g.
  `devices/plug1/cmd`). Re-learning therefore carries existing
  subscriptions forward (`carried_forward_sub` in the profile). Mosquitto
  does not log UNSUBSCRIBE, so a subscription that is no longer used is
  only removed by a full reset.
- **Mosquitto's default log level silently breaks log-tailing-based
  profiling.** The first real `docker compose up -d --build` run came up
  with every device stuck at `learning` and zero traffic recorded, even
  though devices were genuinely publishing the whole time. Cause:
  `mosquitto.conf`'s default `log_type` set (error/warning/notice/
  information) only logs connection events, not the `Received PUBLISH` /
  `Received SUBSCRIBE` lines the profiling engine's log parser depends on —
  those only appear at `log_type debug`. Fixed by adding `log_type debug`
  to the config. While tracing this, also hardened `log_parser.py`'s
  `tail_follow()`: the profiling window's 180-second deadline was only
  re-checked when a new log line arrived, so a quiet broker could in
  theory stall the check indefinitely — it now yields on every poll
  regardless, so the deadline fires on schedule either way.

## Current status & limitations (be upfront about this in the report)

- The full pipeline — device simulation → traffic logging → profile
  generation → automatic ACL policy conversion → live enforcement → attack
  detection → quarantine → dashboard — **has been run and verified
  end-to-end, in Docker, on a real machine** (not just tested in isolation),
  including live tests reproducing both required attack scenarios and
  confirming quarantine actually revokes access. Devices correctly flip
  from `learning` to `active` once the profiling window completes.
- The **device / management / quarantine network segmentation** described in
  AT2 §2.1 is defined in `docker-compose.yml` (`device_net`, `mgmt_net`,
  `quarantine_net`), and the profiling engine and dashboard are deliberately
  kept off `device_net` entirely (they only ever read a shared log/DB
  volume, never talk to devices over IP) — a stronger isolation property
  than AT2 asked for. However, **actively moving a quarantined device's
  container into `quarantine_net`** (rather than only revoking its MQTT
  ACL, which is what's implemented and tested) is not yet wired up — it
  would need the enforcement gateway to call the Docker API, which was
  deliberately deferred pending a decision on whether to mount the Docker
  socket into that container (a real attack surface to weigh against the
  benefit, worth a line in "possible improvements").
- The `network_layer_rules.nft.txt` nftables output is generated but not yet
  applied to a host firewall — see the design decision above for why.
- This was originally developed and tested in a sandbox without a Docker
  daemon available, so the Python logic was first verified live against a
  real Mosquitto broker running directly, not inside Docker. That gap has
  since been closed: `docker compose up -d --build` has now been run for
  real, hit one real bug (the log-level issue above), and after the fix
  ran cleanly end-to-end — devices reaching `active` status as expected.
- **The post-review changes (Oct 2026) are verified by the offline test
  suite (`tests/`), not yet by a full `docker compose up` run** — do one
  clean run (reset → up → wait for `active` → both attacks → a
  `relearn`) before relying on them in the demo.
- Clustering and the provisional templates are demonstrated with
  simulated devices, where same-type devices behave almost identically
  (cluster diameter ≈ 0). With real devices, `CLUSTER_RADIUS` would need
  tuning against observed data.
- Formal evaluation (accuracy / false-positive rate against defined test
  cases, per AT2's dashboard requirement) is planned for the Testing and
  Evaluation week (Week 11) rather than this checkpoint; the dashboard
  currently shows raw counts (allowed/denied traffic, events by type) as a
  proxy.

## Repo layout

```
mosquitto/            broker config, ACL templates, Docker image + reload watcher
devices/              simulated MQTT device (parameterised by env vars)
profiling-engine/     traffic -> profile -> policy pipeline
                      (profiler.py, topic_model.py, clustering.py, policy.py)
enforcement-gateway/  violation detection, quarantine, attack scripts
dashboard/            Flask + SQLite backend API and web UI
shared/               bind-mounted volume: profiles/*.json (+ history/),
                      analysis/clusters.json, control/ (re-learn requests),
                      data/testbed.db
scripts/              setup_credentials, reset, relearn (.sh + .ps1)
tests/                offline tests for the profiling engine
```
