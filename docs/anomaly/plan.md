# Plan: a deep learning model that finds anomalies in incoming traffic

**Approved 2026-12-24 by the project lead, with two additions: attention against a slow increase, and a global overview.** The binding rules of AN-1 are in `experiments/configs/an1_rules.md`, written before any training. Phase 6 and its recordings still need their own approval. The project lead's vision, in their words: "a Deep Learning model that monitors the incoming traffic and finds out anomalies".

## Where we stand
| Part of the vision | Today | Gap |
|---|---|---|
| Deep learning | `tcn_2s`, a small network trained on **labelled attacks** | On families left out of its training it finds 19 % on average (E-P4-DEV-1). It flagged 97 % of the normal traffic of one plug it had not seen (E-P5-1) |
| Finds anomalies | the device profile, **a statistic, not a network:** how far a 2 s unit rises above everything the device did in 300 s | It only sees counts that rise above the range. An attack within the range is missed by construction |
| Monitors traffic | recorded captures only | no live path from the network to the model |

Two earlier results set the bar:
- **The profile is strong.** Mean recall over left-out families 84 % at a false positive rate below 0.5 % (E-P4-2), and 97 to 98 % on the plug (E-P5-1). Its gaps: MQTT topic abuse from `attacker-01` (0 %, though it found all such attacks by the plug), and attacks at a tenth of the usual rate (76 %, simulated).
- **Our first deep anomaly model failed its check.** The autoencoder flagged 94 % of the flows of a sensor left out of training (E-AUDIT-6). It worked per flow, with one threshold for all devices.

## The idea: motion detection for traffic
The project lead's picture (2026-12-24): like motion detection, the system has a concept of standard traffic and calculates the deviation from it, in an advanced form. A motion detector keeps a model of the empty scene and marks what differs. Carried over:

| Motion detection | Here |
|---|---|
| Background: the scene without movement | the device's standard traffic |
| Difference between picture and background | deviation of the next 2 s from the prediction |
| Each pixel has its own noise level | each feature has its own normal variation |
| Several backgrounds per pixel (a waving tree) | **several normal states** per device: idle, reporting, reconnecting |
| Small specks are ignored, a connected area counts | **one odd unit is a hint, several in a row are an event** |
| The marked area shows where something moved | **the alert names the device and the features that deviate** |
| The background slowly follows the daylight | **the standard slowly follows the device** (optional, see below) |

**The advanced part:** a plain motion detector compares with a fixed picture. The network predicts what should come next from the last 16 s, so the same amount of traffic can be normal at one moment and odd at another.

**The slow update is a risk.** Someone who raises their traffic little by little could teach the system that the attack is normal. AN-1 therefore starts with a fixed standard. The update is a separate trial: it learns only from units that were not flagged, and it is kept only if a slowly growing attack (simulated) is still found.

**The two additions of the project lead:**
- **Attention against the slow increase.** The network looks back at the device's first 300 s, which stay fixed, and not only at the last 16 s, which an attacker can shape. A slow increase can move the recent past but not this reference.
- **Global overview.** The network also attends to what all other devices do at the same time. Something odd on one device alone can then be told from something that happens to all.

## The model
**A network that learns to predict normal traffic. What it predicts badly is an anomaly.**
- **Input:** the last 8 units of 2 s of one device (16 s, as `tcn_2s`), with the 21 features of the profile. No address, name, port number or MAC address (ADR-009).
- **Output:** for each feature the expected value of the next unit **and how much it normally varies.** Without the second, every ordinary burst would be an anomaly. The prediction may hold up to 3 normal states, each with its own values and share.
- **Network:** the existing small TCN (`models/tcn/model.py`) with another output layer. No new architecture and no new dependency.
- **Training:** normal traffic only. No attack is used for training, for the threshold (0.5 % of normal units of devices left out, as in the rules; the draft said 1 %) or to choose the network. Attacks serve only the comparison and the go decision.
- **Adapting to a device:** the first 300 s set the scale of its errors. The network itself is not retrained there.
- **Silence is not an alarm.** In our recordings some devices go quiet while they attack, which is a trait of the recording. The score therefore counts only what rises above the prediction, as the profile does. A two-sided score is reported as an audit, never as the result.

- **Result per unit:** one deviation score and the three features that contribute most. **An event** is 2 flagged units within 3. The limits below count units, so that this filter cannot hide false alarms; events and their delay are reported beside them.

## What it is compared with
All on identical units and with the same 300 s:
1. **the device profile** (frozen),
2. **a linear prediction** from the same 8 units: it shows whether the *network* adds anything,
3. **a mixture of normal states without a network** (Gaussian mixture on the device's own 300 s): the classic method of motion detection,
4. **the autoencoder,** now on 2 s units and with a threshold per device: a fair second chance.

**The simplest one that is not clearly worse is kept.** If that is the profile, the report says so.

## Steps
| Step | Work | Needs |
|---|---|---|
| AN-1 | Build and compare on recordings already used. **Done 2026-12-25: stop** | approval of this plan; training on the laptop |
| AN-2 | Freeze model and limits, register the protocol | AN-1 passed |
| AN-3 | Final test on new recordings | recordings, see below |
| AN-4 | Live monitoring in the lab, alerts only | AN-1 passed; the lab running |

### AN-1: development
- **Data:** about 100 device-hours of normal traffic, from 13 virtual devices. Six of them have about 14 hours each, the others 0.6 to 5.5. Time around attacks (window plus 16 s) is left out of training. The captures of Phases 4 and 5 become development data with this step; their published results stay as they are.
- **The real limit is 13 devices, not hours.** So every device is left out of training once and then judged as a new one. The two extra plugs are left out together with the first, because three plugs are one kind of device.
- Three training seeds; the limits hold for their mean, and each seed is reported. All attempts are recorded in the registry, failed ones too. Four versions of the network, to keep the search small: with and without each of the two additions. The version with both is the main model; the others show what each part adds.
- **Go, if** over the left-out devices the false positive rate is at most 1 % of active units on average and at most 2 % on each, and the network is at least 5 points better than **each** of the profile, the linear prediction and the Gaussian mixture in recall of weak attacks (a tenth of the rate, simulated), or of topic abuse from `attacker-01`, without being more than 2 points worse on the other attacks.
- **Stop, if not.** Then the finding is that a statistic is enough on this traffic. The system keeps the profile for anomalies and the TCN as its deep learning part.

### AN-3: final test, limits proposed
**Proposal: use the recordings that Phase 6 needs anyway** (`docs/phase6/draft.md`). It brings four new kinds of device whose programs are written blind, and 56 attacks per set, half of them at a tenth of the rate. The network joins as one more frozen method. That saves a second campaign of about ten hours. It requires that Phase 6 is approved, and that the network is frozen before its first capture.

| | Measure, in each of the two sets | Limit |
|---|---|---|
| H1 | false positive rate on active units, **each** of the 4 new devices | at most 2 % |
| H2 | recall at the usual rate, mean over device-family pairs | at least 80 % |
| H3 | recall at a tenth of the rate, minus that of the profile | at least 10 points |

H1 and H2 are the limits already proposed for the profile. **H3 decides whether deep learning is worth it here.** It is judged alone: a failed H3 means "no benefit shown", also if H1 and H2 hold.
Later, the login recordings of COV-3 test the frozen network on one more unfamiliar kind of attack.

### AN-4: live monitoring
- Read packets at the gateway as they arrive, build the 2 s units, score them, raise an alert. **It blocks nothing,** and an anomaly score alone still cannot restrict a device (ADR-011).
- Test: the same traffic, once live and once from the recording, must give the same units and scores.
- Measured: delay from the packet to the alert, lost packets, memory. "Real time" is claimed only with these numbers, and only for the computer they were measured on.

## What happens to the rest
- The written rules for logins, topics and ARP stay. They cover attacks that barely change the traffic. A forged ARP message is booked under the forged address, so no model on these features can find its sender.
- The supervised TCN stays as it is. It can name a known attack; an anomaly model can only say "unusual".
- **Order:** AN-1 before COV-3. The captures for COV-1 to COV-3 wait until then.
- Wi-Fi attacks are not covered. They happen below the IP layer and need their own data (COV-4, COV-5).

## How it can fail
- **13 devices are too few** to learn what "normal" means in general. This is the likeliest failure, and it is how the autoencoder failed.
- **The profile leaves little room.** On loud attacks it is near 100 %, so a benefit can only show on weak or well hidden ones.
- **An anomaly is not an attack.** Rare normal activity after the 300 s, such as a firmware update, will be flagged. Phase 6 measures it.
- **An attack during the first 300 s** would be learned as normal. Not tested here.
- **Our devices are programs** with regular habits. Real ones may be harder or easier to predict.

## Not new
Learning a device's normal traffic with a network is established. No novelty is claimed for the model:
- Kitsune (Mirsky et al., NDSS 2018) and N-BaIoT (Meidan et al., 2018): autoencoders trained on normal traffic.
- **DIoT (Nguyen et al., ICDCS 2019) is the closest:** a recurrent network (GRU) per device type predicts how likely the next packet is after the ones before it, and an alarm needs several unlikely packets in one window. Prediction, deviation and the event rule are therefore not new. Different here: 2 s units instead of single packets, one network for all devices instead of one per type, and judging a kind of device that was never in training after 300 s.
- Sarfraz et al. 2024 ("Quo Vadis, Unsupervised Time Series Anomaly Detection?") report that simple baselines match or beat deep models. Kim et al. 2021 show that a common way of scoring (point adjustment) overstates results. That is why there is a linear baseline here, and why every 2 s unit is counted as it is.

DIoT and Kitsune were checked in the full text for these points only, the last two as excerpts. All must be read in full before they are cited in the paper. What may be worth reporting is the controlled comparison on devices nobody designed for, whichever way it ends.

## Result of AN-1, 2026-12-25: stop

**The network fails all three limits. The device profile stays; AN-2 to AN-4 do not follow for this network.** Exploratory: captures used before, weak and growing attacks simulated. Details: `E-AN-1` in the registry, `experiments/results/E-AN-1/`.

A second independent review on 2026-12-26 checked the amended code. It rebuilt the units from the 209 recordings, re-scored all 108 saved networks from their weights, and recomputed thresholds, rates and verdict with its own code: the same result on every condition. It found no error that puts the network at a disadvantage. The slow increase was not rebuilt.

**What the stop does not say.** Every method in the table fails the first limit, the frozen profile included (worst device 3.7 to 8.8 %). The network fails the second and third limit in each seed (a tenth of the rate 48, 31, 33 %; usual rate 88, 79, 83 %). That the profile is enough is not shown: it finds none of the attackers' topic abuse.

| Method (devices left out, mean of three seeds) | False alarms, mean / worst device | Attacks found, usual rate | A tenth of the rate | Slow increase: share of the attack at the first event |
|---|---|---|---|---|
| **Network with both additions** | 1.2 / 8.0 % | 83 % | 37 % | 29 % |
| Network with attention to its own standard | 1.1 / 8.4 % | 92 % | 45 % | 23 % |
| Network with the global view | 1.1 / 8.1 % | 78 % | 36 % | 37 % |
| Network with neither | 0.8 / 3.7 % | 84 % | 53 % | 21 % |
| Device profile, frozen | 1.3 / 8.4 % | 98 % | 59 % | **11 %** |
| Device profile, common threshold rule | 1.1 / 8.4 % | 94 % | 46 % | 18 % |
| Gaussian mixture | 1.2 / 8.8 % | 94 % | 53 % | 18 % |
| Linear prediction | 0.6 / 4.1 % | 69 % | 47 % | 26 % |
| Autoencoder | 0.6 / 3.9 % | 78 % | 48 % | 28 % |

Usual rate without topic abuse by the attackers, which none of the methods in the table finds (at most 0.3 % of the units).

- **Attention to the device's own standard** helped at the usual rate (84 to 92 %) but not against weak attacks or the slow increase. It brings the network close to what the profile already does.
- **The global view made it worse** in every measure of detection, alone and together with the attention.
- **The slow increase** was found earliest by the frozen profile (11 %). Its fixed standard does not explain that alone, because every method is scored against one: with the common threshold rule the profile (18 %), the mixture (18 %) and the network with neither addition (21 %) are close. The additions made it later (23 to 37 %).
- **False alarms:** most come from the two attackers in captures without an attack (91 % of the network's flagged normal units are theirs, by the reviewer's count, and 63 % of the frozen profile's). There they contact more devices at once than in the captures their standard comes from. This weakness of the short captures raises the threshold for all other devices. Without the attackers as normal devices, checked **after** the verdict, the network passes the first limit but stays 26 points behind on weak attacks and 19 at the usual rate. The verdict does not depend on it.
- A score that also counts what falls below the standard finds a third of the topic abuse (mixture, 35 %). The attackers' normal traffic stops while they attack, so this may be the recording procedure and not the attack. It is no evidence.
- **Long captures apart,** where a device is judged by its own first 300 s, as in real use: network 80 % at the usual rate and 28 % at a tenth, frozen profile 99 and 80 %; false alarms 0.03 and 0.33 %.
- **Training length:** with three times the steps on one fold, tried by the reviewer after the verdict, the recalls of that fold moved by at most 2 points. Training had not fully converged.
- **Limits:** 12 devices of 9 kinds, one network setting without search, one training length. This says that this network does not beat the profile on this data, not that no network can.

## Decisions, approved 2026-12-24
1. The go limits of AN-1 and the limits H1 to H3.
2. AN-1 before COV-3.
3. The final test on the Phase 6 recordings. **Open:** Phase 6 itself still needs its own approval.
