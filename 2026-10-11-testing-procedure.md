# Testing procedure — post mid-semester changes

How to verify every change made after the mid-semester feedback, plus a
regression check that enforcement still works. Written for **Windows +
PowerShell + Docker Desktop**, run from the `iot-testbed` folder.

**Time:** about 45 minutes, mostly waiting for 3-minute learning windows.
**Tip:** keep two PowerShell windows open: one showing logs, one for commands.
Keep the dashboard open at **http://localhost:5000** throughout (it refreshes
every 3 s). Take a screenshot at each ✅ — they make good evidence for the
final report and logbook.

### Handy commands (use any time)

```powershell
docker compose ps                                          # all services running?
docker compose logs -f profiling-engine enforcement-gateway # live logs (window 1)
Get-Content mosquitto\config\acl.conf                      # the live access-control policy
Get-Content shared\profiles\plug1.json                     # a device's learned profile
Get-Content shared\analysis\clusters.json                  # behavioural clusters
```

If PowerShell refuses to run the `.ps1` scripts, run this once:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

---

## Part A — Offline tests (2 min, no Docker needed)

```powershell
python -m unittest discover -s tests -v      # or: py -m unittest discover -s tests -v
```

✅ Ends with `Ran 20 tests ... OK`. (The `[profiler] ...` lines in between are normal.)

---

## Part B — Clean start, initial learning, learning-phase safeguards

**B1. Reset** (this is required once, so plug2/sensor2 get credentials):

```powershell
.\scripts\reset.ps1
```
✅ Prints `Reset complete`.

**B2. Start everything:**

```powershell
docker compose up -d --build
docker compose ps
```
✅ 9 services running: mosquitto, plug1, plug2, camera1, sensor1, sensor2,
profiling-engine, enforcement-gateway, dashboard. Dashboard shows 5 devices, all **learning**.

**B3. Try to poison the learning phase — do this straight away, within the first 3 minutes.**
These use sensor2's credentials to (a) subscribe to another device's topic and
(b) publish a one-off message:

```powershell
docker compose exec mosquitto mosquitto_sub -h localhost -u sensor2 -P sensor2-demo-pass -t devices/camera1/motion -W 3
docker compose exec mosquitto mosquitto_pub -h localhost -u sensor2 -P sensor2-demo-pass -t devices/sensor2/debug -m test
```
(`mosquitto_sub` printing `Timed out` after 3 s is expected.)

✅ Events table, straight away:
- `learning_anomaly` — sensor2 — `devices/camera1/motion` — *not learned (sub): outside the device's own namespace (devices/sensor2/)* (shown in orange)
- `topic_scan_probe` — sensor2 — from the enforcement gateway, *1 distinct so far*. sensor2 is **not** quarantined (threshold is 3).

**B4. Wait ~3 minutes for learning to finish.**

✅ Dashboard:
- All 5 devices **active**, Profile **v1**.
- Learned topics: camera1 **4**, plug1/plug2/sensor1/sensor2 **3** each (same as the mid-sem report).
- sensor2 has an orange **review (2)** badge.
- Events: `profile_generated` ×5 (*3 topic(s) learned (v1, granularity exact, 3 ACL rule(s))*, sensor2's ends with *2 item(s) excluded - needs review*), one `clusters_updated`, one `policy_generated`.
- **No** `profile_deviation` events (normal traffic must not trigger advisories).

✅ Policy: `Get-Content mosquitto\config\acl.conf` — each device has a
`# profile v1, source: observed, granularity: exact` block. Under `user sensor2`
there is **no** `devices/camera1/motion` and **no** `devices/sensor2/debug`.

✅ Profile: `Get-Content shared\profiles\sensor2.json` — `"needs_review": true`
and `excluded_topics` lists both items with their reasons (the debug one says
*published only 1x during learning (< MIN_PUBLISH_OBSERVATIONS=2)*).

---

## Part C — Behavioural clustering (1 min)

✅ Dashboard **Behavioural clusters** panel shows:
- **C1** camera1
- **C2** plug1, plug2
- **C3** sensor1, sensor2

Each card shows a template (e.g. C2: `cmd` sub · `heartbeat` pub ~30s · `status` pub ~15s).
The device table's **Cluster** column matches.

✅ `Get-Content shared\analysis\clusters.json` — under `pairwise_distances`,
`plug1|plug2` is small (below 0.1) and `plug1|sensor1` is above the radius (0.35).

If a plug and a sensor end up in the same cluster, or two plugs end up apart,
note the distances. `CLUSTER_RADIUS` may need tuning, which is worth a line in the report.

---

## Part D — Regression: enforcement still works (2 min)

**D1. Unauthorised publish** (camera1 credentials, off-profile topic):

```powershell
docker compose exec enforcement-gateway python attacks/attack_unauthorized_publish.py --broker mosquitto --device camera1 --password camera1-demo-pass --target-topic "botnet/c2/checkin" --repeat 1
```
✅ `acl_denied_publish` event for camera1. camera1 stays **active**. Traffic table shows a **denied** row.

**D2. Topic scan** (sensor1 credentials):

```powershell
docker compose exec enforcement-gateway python attacks/attack_topic_scan.py --broker mosquitto --device sensor1 --password sensor1-demo-pass
```
✅ Within a few seconds sensor1 is **quarantined**; everyone else stays **active**.
`acl.conf` shows `# sensor1: QUARANTINED`.

---

## Part E — "What messages fit": advisory deviations (3 min)

**E1. Oversized payload** (plug1 normally sends ~60 bytes):

```powershell
docker compose exec mosquitto mosquitto_pub -h localhost -u plug1 -P plug1-demo-pass -t devices/plug1/status -m ("x" * 900)
```
✅ Orange `profile_deviation` event for plug1: *[advisory] payload 900 B outside learned band …*.
plug1 stays **active**. The message is still **allowed** in the traffic table (advisory only).

**E2. Message burst** (camera1 `motion` is normally about 1 every 8 s):

```powershell
docker compose exec mosquitto sh -c 'for i in $(seq 1 30); do mosquitto_pub -h localhost -u camera1 -P camera1-demo-pass -t devices/camera1/motion -m burst; done'
```
✅ Orange `profile_deviation` for camera1: *[advisory] NN messages in 60s vs ~7.5 expected (learned interval …s)*.
A payload advisory may also appear, because `burst` is smaller than normal. camera1 is **not** quarantined.

**E3. Cooldown:** re-run E1 within 60 s. ✅ No second payload advisory for plug1.

---

## Part F — Re-learning a device whose behaviour changed (5 min)

**F1. Request a re-learn of plug1:**

```powershell
.\scripts\relearn.ps1 plug1
```
✅ Within ~2 s: `relearn_started` event (*manual re-learn request; confined to its own namespace for 180s*); plug1 shows **learning**.
✅ `acl.conf`: plug1's block is now
```
user plug1
# (re)learning: confined to its own namespace while behaviour is observed
topic readwrite devices/plug1/#
```
and every **other** device's block is unchanged.

**F2. Simulate a firmware update that adds a new topic** (publish it 3 times during the window):

```powershell
1..3 | ForEach-Object { docker compose exec mosquitto mosquitto_pub -h localhost -u plug1 -P plug1-demo-pass -t devices/plug1/energy_kwh -m 1.5; Start-Sleep 5 }
```

**F3. Wait ~3 minutes.**

✅ `profile_updated` event: *v1 -> v2: +1 ['devices/plug1/energy_kwh'] / -0 [] (granularity exact, 4 ACL rule(s))*.
plug1 is **active**, Profile **v2**, Learned topics **4**.
✅ `acl.conf` under `user plug1` has `topic write devices/plug1/energy_kwh` **and still** `topic read devices/plug1/cmd`.
plug1 did not re-subscribe during the window, so this shows the carry-forward fix working.
✅ `shared\profiles\history\plug1.v1.json` exists (the archived old profile). In `plug1.json`, the
`cmd` topic has `"carried_forward_sub": true`.
✅ A new `clusters_updated` event: plug1 and plug2 should still be together in C2.

---

## Part G — Quarantine always wins over re-learning (5 min)

**G1. Re-learn a quarantined device** (sensor1 was quarantined in D2):

```powershell
.\scripts\relearn.ps1 sensor1
```
✅ `relearn_refused` event (*… device is quarantined - release it before re-learning*). sensor1 stays **quarantined**.

**G2. A device gets compromised while it is re-learning:**

```powershell
.\scripts\relearn.ps1 plug2
docker compose exec enforcement-gateway python attacks/attack_topic_scan.py --broker mosquitto --device plug2 --password plug2-demo-pass
```
✅ plug2 goes **learning**, then **quarantined** within seconds. `acl.conf` shows
`# plug2: QUARANTINED`, while the other devices' blocks are unchanged.
You'll also see `learning_anomaly` events for the probed topics (they were not learned).
✅ About 3 minutes later: `relearn_discarded` event (*device was quarantined during its learning
window; profile not changed*), and plug2 is **still quarantined**.

---

## Part H — Restart resilience (1 min)

```powershell
docker compose restart profiling-engine
docker compose logs --tail 20 profiling-engine
```
✅ Log shows `[profiler] resumed saved state for: plug1(active), plug2(quarantined), camera1(active), sensor1(quarantined), sensor2(active)`.
No device goes back to **learning**, and both quarantines stay in place.

> **Take your screenshots now.** Part I resets everything.

---

## Part I — Generic template for a silent device (10 min, fresh run)

**I1. Reset, then start everything *except* plug2:**

```powershell
.\scripts\reset.ps1
docker compose up -d --build mosquitto plug1 camera1 sensor1 sensor2 profiling-engine enforcement-gateway dashboard
```

**I2. Wait ~3 minutes.**
✅ plug2 shows **active** with a grey **provisional** badge (Profile v1).
✅ `provisional_policy` event: *no learnable traffic observed; provisional policy from cluster C2 template (3 topic(s)); automatic re-learn in 180s (attempt 1/3)*.
✅ `acl.conf` under `user plug2`: `# PROVISIONAL policy (source: cluster_template, cluster C2) - automatic re-learn scheduled`,
followed by plug1's pattern applied to plug2 (`topic write devices/plug2/status`, etc.).

**I3. Bring plug2 online now** (before its automatic re-learn starts):

```powershell
docker compose up -d plug2
```

**I4. Wait ~3 minutes** → ✅ `relearn_started` for plug2 (*provisional policy - re-learning from the device's own traffic …*).
**Wait ~3 more minutes** → ✅ `profile_generated` for plug2: *3 topic(s) learned (v2, …); replaces provisional policy*.
The provisional badge is gone. `acl.conf` has a normal `# profile v2, source: observed` block that
**includes** `topic read devices/plug2/cmd`. A new `clusters_updated` event shows C2 = plug1+plug2.

---

## Part J (optional) — Topic granularity (5 min per mode)

1. In `docker-compose.yml`, under `profiling-engine`, set `TOPIC_GRANULARITY: "auto"`.
2. `.\scripts\reset.ps1`, then `docker compose up -d --build`, then wait ~3 minutes.
3. ✅ `acl.conf` under `user camera1`: `topic write devices/camera1/+` and `topic read devices/camera1/cmd`
   (camera1's 3 published topics were merged). plug1/sensor1 are unchanged (only 2 published siblings, below the threshold of 3).
   The dashboard shows camera1's learned topics as `4 (2 rules)`.
4. Optional: with `"namespace"`, every device gets a single `topic readwrite devices/<id>/#` rule.
5. **Set it back to `"exact"`** (and reset) when you're done.

---

## Results sheet (copy into the logbook / report)

| # | Test | Expected | Pass/Fail | Screenshot |
|---|---|---|---|---|
| A | Offline test suite | 20 tests OK | | |
| B | Initial learning + learning-phase safeguards | 5 active; 4/3/3/3/3 topics; sensor2 review (2); poisoned topics not in ACL | | |
| C | Clustering | C1 camera1 · C2 plugs · C3 sensors | | |
| D | Enforcement regression | acl_denied_publish; sensor1 quarantined | | |
| E | Message-fit advisories | payload + rate advisories, no quarantine, cooldown works | | |
| F | Re-learning | v2 with +energy_kwh, cmd kept, v1 archived | | |
| G | Quarantine beats re-learn | relearn_refused; relearn_discarded, still quarantined | | |
| H | Restart resilience | resumed, no re-learning, quarantines kept | | |
| I | Provisional template | provisional from C2 → auto re-learn → observed v2 with cmd | | |
| J | Granularity (optional) | `+` rule in auto mode | | |

## Troubleshooting

- **Devices stuck on learning for more than ~4 minutes:** run `docker compose logs profiling-engine`.
  Check that `mosquitto\config\mosquitto.conf` still has `log_type debug`.
- **plug2 / sensor2 keep restarting, or "not authorised":** credentials weren't regenerated. Run `.\scripts\reset.ps1`.
- **Re-learn request does nothing:** check that the profiling-engine is running (`docker compose ps`) and that
  `shared\control\` exists. The request file disappears once it has been picked up.
- **Dashboard looks like the old version:** press Ctrl+F5, or run `docker compose up -d --build dashboard`.
- **Event timings:** the windows are 180 s (`PROFILE_WINDOW_SECONDS`, `PROVISIONAL_RELEARN_DELAY_SECONDS`). Allow ~10 s of slack.
