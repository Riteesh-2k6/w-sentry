# Phase 4 unseen devices

Written before any evaluation recording (`experiments/configs/p4_protocol.md`, section 1). These three devices are in no development capture and no method is developed on them. Code: `testbed/devices/`, `testbed/network/docker-compose.p4.yml`. All are on the IoT LAN, log one JSON line per event, and take their randomness from their seed (packet timing still varies with the host). Values below are what the compose override sets.

## smart-plug-02 (10.10.1.13)
The same program as `smart-plug-01` (`smart_plug.py`), changed through its environment only.

| | smart-plug-02 | smart-plug-01 in the evaluation captures |
|---|---|---|
| state report | every 5.0 s, jitter 0.3 | every 0.6 s |
| command to itself (toggle) | chance 0.5 per report | 0.15 |
| reconnect | chance 0.08 per report, gap 3 to 12 s | 0.9, gap 0.1 to 0.5 s |

MQTT 1883, client id `smart-plug-02`, topics `home/smart-plug-02/{state,cmd,ack}`, keepalive 30 s. It runs no host discovery.

## camera-01 (10.10.1.14) and media-sink-01 (10.10.2.42)
One long-lived TCP connection to the sink on port 9000, through the gateway. It sends chunks of 4096 random bytes. The mean rate is 2 chunks per second (about 8 KiB/s), swinging by +-50 % with a period of 180 s (random phase), with 10 % noise on each interval. After each chunk it reconnects with chance 0.004 (about once in two minutes), after a gap of 1 to 4 s. At container start the camera may wait up to about 10 s for the sink to listen (`sink_wait` events) before an attempt counts as a failure. The sink reads, discards, and logs each connection's byte count. The sink sends no application data. No MQTT. Standard library only.

## thermostat-01 (10.10.1.15)
MQTT 1883, client id `thermostat-01`. A report on `home/thermostat-01/report` about every 60 s (jitter 0.1): temperature, setpoint, heating on or off. With chance 0.2 per report it issues a setpoint command on `.../set` at a random moment before the next report and answers it on `.../ack`. Between reports there are only MQTT keepalives (30 s). In the benign evaluation capture it moves its reports to `home/thermostat-01/zone2/report` at 450 s: a permitted change of topic.

## Broker access
The anonymous listener's ACL is the pattern `home/%c/#`, so each client id may use only its own namespace. No broker file changed.

## Attacks
Each device can run `testbed/attackers/attack.py` under its own address while it keeps working, as in condition D of M3. Every attack lasts 20 s except the camera's host sweep, which lasts 30 s as in M3; `attack.py` refuses targets outside the lab networks.

| Start after the attack code starts | smart-plug-02 | camera-01 | thermostat-01 |
|---|---|---|---|
| 340 s (after the 300 s observation time) | flood_tcp, broker:1883, 21/s | scan_host, 10.10.1.0/24 and broker, 25/s requested, 30 s (window 340 to 370 s) | mqtt_auth_abuse, broker:1884, 10/s |
| 120 s (inside it) | scan_port, broker ports 1700 to 2699, 50/s requested (about 40/s achieved, so about 800 ports in 20 s) | flood_udp, broker:9999, 25/s | mqtt_topic_abuse, broker:1883, 3 rounds/s, client id `thermostat-01-x` |

Rates and targets are those of the M3 same-device pairs of the same family. Requested and achieved rate differ for the sweep: each ARP probe opens a socket, so real sweeps reach about 15 probes/s (M3: 462 probes in 30 s), and the broker's ICMP echo comes last in each round, so usually one echo is sent. Floods pace against deadlines and reach the requested rate.

The captures that hold these attacks last 450 s and contain the known devices of condition D (no `attacker-01`) and all three unseen devices.

## Seeds
Seeds 29 and 31. In each set the benign capture (n = 0) and the six captures with an unseen device's attack (n = 1 to 6, after then inside, each in the order plug, camera, thermostat) add 1000 * n to every device seed, so that no two replay one schedule. The attack seed is the set's seed. The fixed rule was chosen without looking at any resulting schedule.

## What these captures can and cannot show
- camera-01's UDP flood goes to the broker host, with which the camera has no benign session. That makes it easier to find than a flood toward a known peer. It is in the inside-observation row, which is only reported.
- During camera-01's host sweep, ARP exchanges of the camera and of other devices are labelled attack at flow level. Unit truth is per device and window and is not affected.
- In the benign capture `attacker-01`'s benign phases are set to outlast the capture. In the Phase 4 development captures `p4dev_benign_*` they do not: `attacker-01` is silent for the tail of each, about 80 s.
