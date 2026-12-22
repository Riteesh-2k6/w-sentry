# Protocol: MQTT-aware detection (E-MQTT-1, E-MQTT-2)

Written before any model of this experiment was trained. Already known when it was written: the topics used in the two
training captures 054517Z and 060850Z (every benign client stays inside the broker's ACL namespace, all abuse is outside
it, and Mosquitto answers a forbidden SUBSCRIBE with SUBACK code 0), and every published result on seeds 13 and 17.

**Status: exploratory.** Seed 13 (validation, also early stopping) and seed 17 (test) have been used before. No result
here is a held-out confirmation. Frozen models (E-M3-*) are not changed.

## Question
Does information about MQTT behaviour fix the topic-abuse errors of E-M3-ERR-1/2, and does a learned model add anything to
a written rule? Only if it does is a new (gated, two-branch) architecture justified.

## Inputs
Split `identity_phase3b_h1a`, 2 s bins, windows of 8 bins, stride 1, label of the last bin, as E-M3-TCN-8.
- F: the 23 flow features of timebin 0.1.0 plus the mask.
- M: the 10 features of `mqttbin_schema_v0.1.0.json`. Two of them are *policy* features that compare traffic with the
  gateway's own configuration (`mqtt_outside_ns`, `mqtt_id_mismatch`); the other eight are *behaviour* features.
- Variants: F, F+M, F+Mb (behaviour features only).
No topic, client id or address is a feature.

## Detectors (multi-class; attack = any class but benign)
1. Rule: topic abuse if the last bin has `mqtt_outside_ns` > 0.
2. Random forest (settings of m3_baselines.json) and TCN (settings of m3_tcn_h1a.json, unchanged) on each variant,
   seeds 0, 1, 2.
3. Hybrid: model F with its topic-abuse probability removed; the rule alone assigns that class.
4. Blind: F+M models scored with every MQTT feature set to zero, as if MQTT were encrypted.

## Hypotheses and decisions, fixed now
- HQ1: for both model types, F+M has fewer topic-abuse false positives than F, with topic-abuse recall not lower.
- HQ2: F+Mb keeps topic-abuse recall >= 0.8 with fewer false positives than F. If not, the learned part only repeats the
  policy features and must not be described as learned MQTT behaviour.
- Architecture gate. A two-branch gated TCN is built only if, on seed 13 and on seed 17 alike, (a) TCN F+M has a macro-F1
  at least 0.01 above both the forest on F+M and the best hybrid, and (b) blind scoring costs TCN F+M at least 0.01
  against TCN F (there is something for a gate to repair). Otherwise it is not built and this is reported.
Mean over training seeds decides. All runs are reported, also the negative ones.

## Confirmation
Needs captures no model here has seen. The independent captures (seeds 19 and 23) may be scored once with the checkpoints
and code of this commit series after their primary evaluation is finished, without any retuning. A stronger test needs new
scenarios: abuse inside the device's own namespace, a benign device using new topics, a spoofed client id, a renamed
namespace, and MQTT over TLS.
