# How to test the IoT testbed — simple step-by-step guide

Follow the steps in order. Each step tells you what to **do** and what you
should **see**. Dashboard names match the plain-English dashboard; the small grey
text under each event is its technical name. Copy each command exactly, paste it into PowerShell, and press Enter.

⏱️ About 45 minutes, mostly waiting. 📸 = take a screenshot for the report.

---

## Before you start (one time only)

**Step 1 — Start Docker.**
Open **Docker Desktop** from the Start menu. Wait until the bottom-left corner says **Engine running**.

**Step 2 — Open PowerShell in the project folder.**
Open **PowerShell** from the Start menu, then paste:

```powershell
cd "C:\Users\User\OneDrive\Desktop\Claude\capstone\IOT test\iot-testbed"
```

**Step 3 — Allow the project scripts to run.**

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```
If it asks, type **Y** and press Enter.

---

## Part 1 — Quick check (2 minutes, no Docker needed)

**Step 4 — Run the automatic tests.**

```powershell
python -m unittest discover -s tests
```
✅ **See:** the last lines say `Ran 20 tests` and `OK`. 📸
(If it says Python isn't found, try `py -m unittest discover -s tests`. If that also fails, skip this part.)

---

## Part 2 — Start the system and let it learn (5 minutes)

**Step 5 — Reset everything to a clean state.**

```powershell
.\scripts\reset.ps1
```
✅ **See:** `Reset complete`.

**Step 6 — Start all the services.**

```powershell
docker compose up -d --build
```
✅ **See:** each service listed as `Started`. The first time this can take a few minutes.

**Step 7 — Open the dashboard.**
In your web browser, go to **http://localhost:5000**.
✅ **See:** 5 devices (plug1, plug2, camera1, sensor1, sensor2), all with a purple **Learning** label.

**Step 8 — Try to sneak in extra access. Do this straight away, before 3 minutes are up.**

```powershell
docker compose exec mosquitto mosquitto_sub -h localhost -u sensor2 -P sensor2-demo-pass -t devices/camera1/motion -W 3
docker compose exec mosquitto mosquitto_pub -h localhost -u sensor2 -P sensor2-demo-pass -t devices/sensor2/debug -m test
```
(The first command waits 3 seconds and says `Timed out`. That's normal.)
✅ **See** in **Recent security events**: an orange **Not allowed during learning** row for sensor2.

**Step 9 — Wait until learning finishes (about 3 minutes from Step 6).**
✅ **See:**
- All 5 devices show a green **Protected** label and **version 1** in the Rules column.
- Channels it uses: camera1 **4**, the other four devices **3** each.
- sensor2 has an orange **Check: 2 left out** badge. Those are the 2 things it tried in Step 8, which were **not** learned.
- No orange **Unusual message** events (normal traffic shouldn't cause warnings). 📸

---

## Part 3 — Check the device groups (1 minute)

**Step 10 — Scroll to "Device groups" on the dashboard.**
✅ **See** three groups:
- **Group 1:** camera1
- **Group 2:** plug1, plug2
- **Group 3:** sensor1, sensor2 📸

---

## Part 4 — Check the attacks are still blocked (2 minutes)

**Step 11 — Attack 1: send a message to a forbidden topic.**

```powershell
docker compose exec enforcement-gateway python attacks/attack_unauthorized_publish.py --broker mosquitto --device camera1 --password camera1-demo-pass --target-topic "botnet/c2/checkin" --repeat 1
```
✅ **See:** a red **Message blocked** event for camera1. camera1 stays **Protected**.

**Step 12 — Attack 2: scan other devices' topics.**

```powershell
docker compose exec enforcement-gateway python attacks/attack_topic_scan.py --broker mosquitto --device sensor1 --password sensor1-demo-pass
```
✅ **See:** within a few seconds, sensor1 turns red: **Blocked**. All other devices stay **Protected**. 📸

---

## Part 5 — Check unusual messages raise warnings (2 minutes)

**Step 13 — Send a message that's far too big.**

```powershell
docker compose exec mosquitto mosquitto_pub -h localhost -u plug1 -P plug1-demo-pass -t devices/plug1/status -m ("x" * 900)
```
✅ **See:** an orange **Unusual message (warning only)** event for plug1 saying *Message size was 900 bytes*.
plug1 stays **Protected**, because this is only a warning.

**Step 14 — Send a burst of messages.**

```powershell
docker compose exec mosquitto sh -c 'for i in $(seq 1 30); do mosquitto_pub -h localhost -u camera1 -P camera1-demo-pass -t devices/camera1/motion -m burst; done'
```
✅ **See:** an orange **Unusual message (warning only)** event for camera1 saying *Sent … messages in 60 seconds; normally about 7.5*.
camera1 stays **Protected**. 📸

---

## Part 6 — Re-learn a device after a "firmware update" (4 minutes)

**Step 15 — Ask the system to re-learn plug1.**

```powershell
.\scripts\relearn.ps1 plug1
```
✅ **See:** plug1 changes back to **Learning**. The other devices don't change.

**Step 16 — Make plug1 use a new topic, like a firmware update would.**

```powershell
1..3 | ForEach-Object { docker compose exec mosquitto mosquitto_pub -h localhost -u plug1 -P plug1-demo-pass -t devices/plug1/energy_kwh -m 1.5; Start-Sleep 5 }
```

**Step 17 — Wait about 3 minutes.**
✅ **See:**
- plug1 is **Protected** again, with **version 2** and **4** channels.
- A **Re-learned: behaviour updated** event saying *Rules v1 → v2. Added: energy_kwh*. 📸

---

## Part 7 — Check quarantine always wins (4 minutes)

**Step 18 — Try to re-learn the quarantined sensor1.**

```powershell
.\scripts\relearn.ps1 sensor1
```
✅ **See:** a **Re-learn refused: device is blocked** event. sensor1 stays **Blocked**.

**Step 19 — Attack plug2 while it is re-learning.**

```powershell
.\scripts\relearn.ps1 plug2
docker compose exec enforcement-gateway python attacks/attack_topic_scan.py --broker mosquitto --device plug2 --password plug2-demo-pass
```
✅ **See:** plug2 goes to **Learning**, then **Blocked** within seconds.

**Step 20 — Wait about 3 minutes.**
✅ **See:** a **Re-learn cancelled: device was blocked** event for plug2, and plug2 is **still Blocked**. 📸

---

## Part 8 — Restart the profiler (1 minute)

**Step 21 — Restart the profiling engine.**

```powershell
docker compose restart profiling-engine
```
✅ **See:** after about 10 seconds the dashboard looks the same. No device goes back to learning, and
sensor1 and plug2 are still **Blocked**.

> 📸 **Take any screenshots you still need now. Part 9 wipes everything.**

---

## Part 9 — A device that's offline at the start (10 minutes)

**Step 22 — Reset, then start everything except plug2.**

```powershell
.\scripts\reset.ps1
docker compose up -d --build mosquitto plug1 camera1 sensor1 sensor2 profiling-engine enforcement-gateway dashboard
```

**Step 23 — Wait about 3 minutes.**
✅ **See:** plug2 shows **Protected** with a grey **Temporary rules** badge, plus a **Using temporary group rules** event.
It has borrowed plug1's group template because it sent nothing itself. 📸

**Step 24 — Turn plug2 on.**

```powershell
docker compose up -d plug2
```

**Step 25 — Wait about 6 minutes.**
After ~3 minutes plug2 starts **Learning** by itself. After ~3 more it learns its own behaviour.
✅ **See:** the grey **Temporary rules** badge is gone, plug2 shows **version 2**, and there's a **Learned normal behaviour** event ending
*Replaces the temporary group rules*. 📸

---

## When you're finished

**Step 26 — Stop everything.**

```powershell
docker compose down
```

---

## Results checklist

| Part | What it shows | Pass? |
|---|---|---|
| 1 | Automatic tests pass (20 OK) | ☐ |
| 2 | All devices learn; sneaky access in Step 8 is **not** learned | ☐ |
| 3 | Similar devices are grouped (Group 1 / 2 / 3) | ☐ |
| 4 | Both attacks still blocked; sensor1 Blocked | ☐ |
| 5 | Unusual messages raise warnings, but nothing is blocked | ☐ |
| 6 | Re-learning picks up the new topic (v2) | ☐ |
| 7 | Quarantined devices can't be re-learned | ☐ |
| 8 | Restart keeps everything as it was | ☐ |
| 9 | Offline device borrows a template, then learns its own | ☐ |

## If something goes wrong

| Problem | Fix |
|---|---|
| `docker` is not recognised | Docker Desktop isn't running. Do Step 1, then try again. |
| A script won't run ("running scripts is disabled") | Do Step 3 again. |
| Devices stay on **Learning** for more than 4 minutes | Run `docker compose logs profiling-engine` and send the output to Claude. |
| plug2 or sensor2 keeps restarting | Run Step 5 (reset) again, then Step 6. |
| Dashboard looks old or doesn't update | Press **Ctrl+F5** in the browser. |

For exact event wording and what to look for in the policy files, see
`2026-10-11-testing-procedure.md`, the detailed version.
