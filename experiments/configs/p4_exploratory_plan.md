# Phase 4: exploratory analyses, written before the evaluation captures

Date: 2026-12-23. Written after the freeze (88b9f06) and before any capture of seeds 29 and 31. The protocol, its limits and the frozen method do not change. Nothing below can change a verdict of E-P4-1 or E-P4-2,
and no threshold, feature or profile is replaced because of it. Every result carries the word "exploratory". Suggested by an outside reader (ChatGPT) and accepted where it can be answered with the planned captures.

Run once, after the registered scoring is stored:

1. **`iat_mean` put back.** Recall per left-out family and benign FPR with `iat_mean` and `pkt_len_mean` added to the profile, thresholds from the same development units. The exclusion is a judgement, not a proof: during topic abuse the
   attacker's own normal traffic stops (median 24 packets per bin against 98), so the feature reacts to how our attack tool is built. A real compromised device may or may not become quieter. The same-device captures, where the workload
   goes on, are the fairer test and are reported separately.
2. **Time to the first flagged unit** of each attack, from the attack's first packet; missed attacks are listed, not dropped. This is detection in recorded traffic with 2 s units, not a latency of a running system.
3. **Attack-level recall** (at least one flagged unit) beside unit recall.
4. **Profile stability.** For each unseen device: how often and when its benign traffic exceeds the 300 s range afterwards, which feature leads, and whether the exceedances cluster.
5. **Attack inside the observation time.** How much the contaminated range rises and what is missed afterwards.
6. **Uncertainty.** Results per set, device, capture and family with their counts. Units of one capture are correlated; intervals, where given, resample captures, not units. Two seeds on one testbed are a controlled campaign, not proof of generalization.

If a limit is missed, the order of inspection is: integrity of the capture, representativeness of the observation time, leading feature, family by family.
