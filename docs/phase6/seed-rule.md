# Phase 6: seeds and times

Committed before the device programs exist. `testbed/orchestration/make_p6_eval.py` follows it.

- Sets: seeds 43 and 47. Capture `n` of a set: 1 to 14 with attacks (960 s), 15 and 16 benign (1800 s).
- Device seeds: `10 * seed + index + 1000 * n`. Index 1 to 6 as before, `smart-plug-02` 7; `door-sensor-01` 11, `voice-assistant-01` 12, `energy-meter-01` 13, `lamp-01` 14. Attack seed: `seed + 100 * (n - 1)`; all four attacks of a capture use it.
- **Who attacks how:** the 14 attacks are the seven families in the order `flood_tcp`, `flood_udp`, `flood_icmp`, `scan_port`, `scan_host`, `mqtt_auth_abuse`, `mqtt_topic_abuse`, first at the usual setting (0 to 6), then at a tenth (7 to 13). In capture `n` the device with position `d` (0 to 3, in the order above) runs attack `(n - 1 + 4 * d) mod 14`. So each device runs each attack once per set, and the four attacks of a capture differ.
- **Times:** drawn with `random.Random(f"p6-{seed}-{n}")`. First the order of the four devices, by `shuffle`. Then four attack starts, uniform in 360 to 900 s after the start of the container and at least 90 s apart from start to start (drawn again until this holds), given out in that order. Attacks last 20 s, the host scan 30 s, so at least 60 s lie between two attacks.
- **Rare activity:** in the same draw, one time per device in the order above, uniform in 10 to 910 s (benign: 10 to 1750 s) after the start of the program. In attack captures it is drawn again until it starts at least 60 s before or 60 s after the start of the device's own attack. It lasts at most 30 s, so at least 30 s lie between the two.
- Smoke test: seed 99. It is never scored and never used for a choice.
