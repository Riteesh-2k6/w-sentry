# Brief for the author of the four device programs

Committed before the programs exist, and not changed afterwards. The author gets this text and the files listed at the end, and nothing else of the project.

## Task
Write four programs that behave on the network like four kinds of smart-home device, and one program that stands in for their cloud servers. The recordings of their normal traffic are used to test a detector on kinds of device it has never seen. Do not try to make the devices easy or hard for a detector. Make them plausible: what would such a device do in a home, how often, and with how much data?

| Program | Device id | Kind |
|---|---|---|
| `door_sensor.py` | `door-sensor-01` | door and motion sensor |
| `voice_assistant.py` | `voice-assistant-01` | voice assistant |
| `energy_meter.py` | `energy-meter-01` | energy meter that sends its readings itself |
| `lamp.py` | `lamp-01` | smart lamp |
| `cloud_stub.py` | `cloud-01` | the servers the devices talk to, on as many ports as needed |

## First the description, then the code
Write `phase6-devices.md` first: for each device its activities, how often and how long each occurs, sizes, protocols, and which of them is the rare one. Give every number a reason. Name a public source with its address if you read one; otherwise write "assumption". Do not claim that a program copies a particular product.

## What every device must do
1. Open its own connections, to the broker or to the cloud program. It is never only the side that answers.
2. Send its first packet within 10 s of its start, and keep trying if a server is not up yet.
3. Send or receive at least one packet in at least one of ten 2 s slots, averaged over a run. Keepalives count.
4. Have at least two kinds of ordinary activity besides keepalives. **How often they occur is your decision.** Some may be seldom.
5. Have exactly one **rare activity** (such as a firmware check or the upload of stored data). It happens once per run, `RARE_AT_S` seconds after the start of the program, and lasts 10 to 30 s. Ordinary activity may go on meanwhile.
6. Take every random choice from `SEED`, so that another seed gives another run. A run lasts 16 to 30 minutes and is ended from outside.

## Log
One JSON line per event on standard output, as the example programs do: `ts`, `device_id`, `event`, and more fields as useful.
- Every activity logs `activity_start` and `activity_stop`, both with `kind` and `rare` (true or false). A single message may log both at once. Keepalives are not logged.
- The first line is `start` and holds all parameters.
- **No event name may end in `_begin` or `_end`.** Those names mark attacks.

## Limits
- Python 3.12, standard library and what the `Dockerfile` installs. No new package, no other file.
- Settings come from the environment: `DEVICE_ID`, `BROKER_HOST`, `BROKER_PORT`, `CLOUD_HOST`, `SEED`, `RARE_AT_S`, plus your own parameters with defaults. Ports of `cloud_stub.py` are constants that both sides share.
- MQTT without a password, only below `home/<device id>/`, with the device id as client id. The broker refuses other topics.
- No other addresses, no name lookups, no broadcast, nothing that resembles an attack. All data is made up.
- At most about 50 kB/s on average per device; short bursts may be faster.
- `DRY_RUN=1` runs a device's schedule without any connection and without waiting, prints the same log with simulated times and stops after `DURATION_S` seconds. It is used to check this brief.

## Changes later
The programs are committed before they send their first packet in the testbed. After that only you may repair a crash or a breach of this brief, without changing a time or a size, and the repair is recorded.

## Files you get
This brief; `Dockerfile`, `thermostat.py`, `camera.py`, `smart_plug.py` and `media_sink.py` from `testbed/devices/`; `acl_anonymous.conf` of the broker. Public web pages may be read. Do not look for other files of the project.
