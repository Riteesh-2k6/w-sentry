# Phase 6 devices

Four invented device programs and a cloud stub. None copies a product. Public pages were used only for orders of magnitude.

## Sources
- [PSC] https://raw.githubusercontent.com/knolleary/pubsubclient/master/src/PubSubClient.h : a common embedded MQTT library defaults to a 15 s keepalive.
- [AVS] https://developer.amazon.com/docs/alexa-voice-service/speechrecognizer-2-0.html (as summarised by a web search): microphone audio is 16 kHz, 16-bit mono PCM (32 kB/s).
- [SHELLY] https://community.home-assistant.io/t/shelly-reporting-frequency/615831 (as summarised by a web search): users report a Wi-Fi energy meter publishing about every 15 s, another about every second.
- [TAS] https://tasmota.github.io/docs/Upgrading/ : ESP8266 lamp/plug firmware is of the order of 500 kB, updated over the air.

Everything not marked with a source is an **assumption**.

## Common
- Ports of `cloud_stub.py`: 8080 (small API calls), 8081 (audio, files, uploads). Two ports stand for two services. Plain HTTP/1.1: real devices would use TLS, but the image gives no certificates and no extra file is allowed.
- `CLOUD_HOST` defaults to 10.10.2.50 and `BROKER_HOST` to 10.10.2.10 (assumption; the testbed sets them).
- All devices count as mains or USB powered, so they stay connected.
- Times between ordinary activities are either `period +- jitter` (timed by the device) or `minimum + exponential` (caused by people or the home, which arrive at random). The "mean" below is the mean gap from the end of one to the start of the next. The first one comes uniformly between the minimum and the mean.
- Every schedule, size and content comes from `SEED`, one random stream per activity kind.
- Rare activity: starts at `RARE_AT_S` (default 600 s, well inside a 16 to 30 minute run), length uniform 12 to 25 s (inside the required 10 to 30 s, with room for a slow last request). Its transfer is paced at one request per second.
- A network step more than 3 s behind schedule (server down) is skipped, not sent in a burst later.

## door-sensor-01 (door and motion sensor)
MQTT below `home/door-sensor-01/`, QoS 0, keepalive 15 s [PSC]. HTTP to the cloud for the rare activity.

| kind | rare | how often | length | data | reason |
|---|---|---|---|---|---|
| `door` | no | mean 240 s, min 20 s | open 3 to 40 s; 1 in 10 left open 60 to 300 s | two messages (open, closed), payload about 45 B | a few dozen openings in a busy hour or two |
| `motion` | no | mean 150 s, min 15 s | 20 to 90 s | two messages (motion, clear), payload about 45 B | movement is more frequent than doors; the clear follows a hold time |
| `health` | no | every 300 +- 30 s | instant | payload about 90 B: battery backup, signal, temperature | slow values need no faster report |
| `log_upload` | **yes** | once | 12 to 25 s | 40 to 120 kB of stored events, POST to port 8081 | 500 to 1500 stored events of about 80 B |

## voice-assistant-01 (voice assistant)
HTTP over TCP, three long-lived connections (control, voice, files).

| kind | rare | how often | length | data | reason |
|---|---|---|---|---|---|
| keepalive | - | every 15 +- 1 s | instant | ping, about 250 B each way | keeps the cloud able to reach it |
| `voice_request` | no | mean 150 s, min 15 s | 2 to 6 s speech, 0.3 to 1 s wait, then the answer | up: 32 kB/s PCM [AVS] in 0.2 s chunks; down: 2 to 10 s of speech at 6 kB/s (48 kbit/s), 12 to 60 kB at once | a household asks something every few minutes |
| `music` | no | mean 600 s, min 60 s | 60 to 240 s | 160 kB per 10 s segment (128 kbit/s) | usual compressed music rate, fetched in segments |
| `state_sync` | no | mean 180 s, min 30 s | instant | up 0.5 to 1.5 kB, down 1 to 4 kB | timers, lists, settings |
| `component_download` | **yes** | once | 12 to 25 s | 0.8 to 2.5 MB from port 8081 | a software component of a small Linux device |

Average: music is 16 kB/s for about a fifth of the time, about 3 kB/s overall, far below 50 kB/s.

## energy-meter-01 (energy meter)
MQTT below `home/energy-meter-01/`, keepalive 30 s. HTTP to the cloud for summaries and the rare activity.

| kind | rare | how often | length | data | reason |
|---|---|---|---|---|---|
| `live_reading` | no | every 10 +- 0.5 s | instant | payload about 140 B: power, voltage, current, total | between the rates users report [SHELLY] |
| `load_change` | no | mean 200 s, min 20 s | 3 to 6 readings, 1 s apart | about 140 B each | a kettle or oven switching; report faster while it settles |
| `interval_summary` | no | every 300 +- 5 s | instant | 600 to 900 B, POST to port 8080 | five-minute billing-style intervals |
| `profile_upload` | **yes** | once | 12 to 25 s | 60 to 160 kB, POST to port 8081 | 1500 to 4000 stored rows of about 40 B |

## lamp-01 (smart lamp)
MQTT below `home/lamp-01/`, keepalive 15 s [PSC]. HTTP to the cloud for the rare activity. No separate controller exists in the testbed, so the lamp program publishes the command to its own `set` topic (as the thermostat example does); the broker sends it back and the lamp answers with its state.

| kind | rare | how often | length | data | reason |
|---|---|---|---|---|---|
| `command` | no | mean 180 s, min 10 s | 0.5 s | command payload about 50 B, state about 100 B | someone switches the light or a scene |
| `dimming` | no | mean 600 s, min 60 s | 4 to 12 commands, 0.2 to 0.6 s apart | same sizes | dragging a slider sends a run of values |
| `status` | no | every 120 +- 10 s | instant | payload about 130 B: state, signal, uptime | periodic health report |
| `firmware_update` | **yes** | once | 12 to 25 s | check about 300 B, image 350 to 700 kB from port 8081 | ESP8266-class image [TAS] |

## cloud-01
Answers each request with as many bytes as the request asks for in `X-Reply-Bytes` (at most 4 MB), and reads and discards what it is sent. It starts nothing by itself.

## Requirement 3: at least one packet in one of ten 2 s slots
It is enough that the longest silence is at most 20 s, because then at least 1 slot in 10 has a packet.

| device | what guarantees traffic | longest gap | share of slots, at least |
|---|---|---|---|
| door-sensor-01 | MQTT PINGREQ/PINGRESP, keepalive 15 s; the client library checks about once a second | 16 s | 2 / 16 = 0.125 |
| voice-assistant-01 | ping every 15 +- 1 s | 16 s | 2 / 16 = 0.125 |
| energy-meter-01 | reading every 10 +- 0.5 s | 10.5 s | 2 / 10.5 = 0.19 |
| lamp-01 | MQTT keepalive 15 s | 16 s | 2 / 16 = 0.125 |

The figures hold while the server is reachable.

## Parameters (environment, with defaults)
`DURATION_S` (0 live: until stopped; 1800 with `DRY_RUN=1`), `SEED` 1, `RARE_AT_S` 600, `DEVICE_ID`, `BROKER_HOST`, `BROKER_PORT`, `CLOUD_HOST`, `KEEPALIVE_S`, and per device the mean gaps named in the `start` line.
In a dry run an ordinary activity that would not finish before `DURATION_S` is left out; a rare activity that has started is finished.
