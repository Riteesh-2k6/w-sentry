# Novelty check: from detection to enforcement, and MQTT awareness

Date: 2026-12-22. Purpose: try to break the claim "an evidence-aware edge firewall for IoT" before the paper makes it.
Method: nine web searches (automated response, enforcement on small boards, sequential evidence, abstention, MQTT features,
topic access, MUD quarantine, SDN mitigation, multi-branch temporal models), then reading of the closest works. This is a
focused search, not a systematic review: finding nothing here does not prove that nothing exists.

## Verdict

**The broad claim does not survive.** Each building block has been published. The sentence in the paper that no prior work
evaluates practical enforcement is true for the rows of its table but false for the literature, and must be corrected.

| Building block | Already published in | What that work leaves open |
|---|---|---|
| Graduated response with automatic rollback | Gulomov et al. 2026 | SDN emulation; the combined results come from a synthetic campaign; acts on one 5 s interval; no count of benign devices restricted |
| Automatic removal of an IoT device after repeated evidence | Korkmaz et al. 2026 | One device evaluated; three consecutive windows of four one-minute bins, which share data; no intermediate step; revocation is durable |
| Automatic isolation with a false-isolation figure | Liu et al. 2026 | Block only; counts sessions, not devices; desktop PC, not a gateway board |
| Reversible, time-limited, logged mitigation at the IoT edge | Tolay 2026 | Design only, states that it reports no measurements |
| MQTT topic authorisation and per-client rate limits in the network | Binh et al. 2026 | Rules only, no learned detector; software switch; learning is future work |
| Gated multi-branch temporal models | TFPAG-Net 2026, TCH-Net 2026 | Flow features only, no MQTT content |
| MQTT features by client id and topic with deep learning | KouhiRonaghi 2025, York University thesis (TabNet) | Row split; client id and topic are used as flow keys, not compared with what the device may do |
| Accumulating evidence before calling a host hostile | Jung et al. 2004 (sequential hypothesis testing) | Scans only |
| Abstaining when unsure | Mohammadi and Yavari 2026 (conformal triage) | About ambiguous flows, not about devices absent from training; recommends, does not act |

## What may still be claimed, if the measurements support it

> We measure, on capture-held-out traffic, how the rule for counting evidence (single prediction, every overlapping window,
> non-overlapping windows) changes the number of attacks contained and of benign devices wrongly restricted, in an IoT
> gateway that combines a compact detector with protocol rules and abstains on devices it was not trained on.

This is a claim about a **measurement**, not about a new mechanism. None of the works read compares these counting rules or
reports wrongly restricted benign devices per rule. It still needs: the comparison on more than one seed, a count of devices
(not windows), and the board. Until then it stays provisional.

A second, smaller observation appears useful: Mosquitto answers a subscription its ACL forbids with SUBACK code 0, so
topic abuse is not visible as a refusal on the wire, and an ACL written with `%c` trusts the client id the client claims.
The gateway can bind the namespace to the device's address instead. Broker behaviour of this kind may be documented
elsewhere; it is reported as an observation in our captures, not as a discovery.

## Consequences for the paper
1. Replace "none evaluates an enforcement path" and add the works above to the related work and the gap table.
2. Do not claim novelty for graduated response, rollback, evidence accumulation, topic rules or gated fusion.
   Proposed replacement in Section `sec:gap` (manuscript not edited here, it is being changed elsewhere): "Edge deployments
   in the table measure inference but not enforcement. Outside the detection literature, automated enforcement has been
   evaluated: graduated response with rollback in an emulated SDN \cite{gulomov2026sdn}, eviction of a single IoT device
   \cite{korkmaz2026closing}, and isolation on a desktop computer \cite{liu2026isolation}. In the works we read, none
   compares how the rule for counting evidence changes the number of benign devices restricted."
3. Say "non-overlapping", not "independent": consecutive windows of one capture remain correlated.

## How each work was read
| Work | Reference | Read |
|---|---|---|
| Gulomov, Jumayev, Bozorov, Boykuziev, Kutlimuratov, Saymanov | Computers 15(9):641, doi 10.3390/computers15090641 | full text (through a reading agent) |
| Liu, Wang, Lin, Zhao, Xu | Sensors 26(22):7228, doi 10.3390/s26227228 | full text (through a reading agent) |
| Korkmaz, Bicakci, Uzunay | arXiv 2607.11649 | abstract, response and limitation sections |
| Tolay | arXiv 2606.10508 | abstract and keyword search of the full text |
| Binh, Luan, Duong, Hai, Nakashima | arXiv 2601.07536 | abstract and keyword search of the full text |
| Lei, Li S., Li W., Wang, Ni (TFPAG-Net) | Sensors 26(18):5865, doi 10.3390/s26185865 | full text page, partly through summaries |
| Bhilwarawala et al. (TCH-Net) | arXiv 2604.11324 | full text page, partly through summaries |
| Mohammadi, Yavari | arXiv 2612.31686 | abstract and keyword search of the full text |
| KouhiRonaghi, *An MQTT Application-Layer Traffic Analyzer ... Using TabNet* | MA thesis, York University, Toronto, August 2025 | title page, abstract and keyword search of the full text |
| Jung, Paxson, Berger, Balakrishnan | IEEE Symposium on Security and Privacy 2004 | search result only |
Not reached: PMC8588509 (blocked by a browser check). Found but not read: OpenTriIDS (PMC13709266), IETF quarantine drafts.
