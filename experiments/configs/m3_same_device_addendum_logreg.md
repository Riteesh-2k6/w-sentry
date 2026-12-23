# Addendum to `m3_same_device_protocol.md`: logistic regression in condition D

Registered: this file's first commit. Date: 2026-12-23. Owner: Member 3. The protocol (204ed2f) is not edited. **No hypothesis, bound, metric, unit rule or verdict rule changes.**

State when written: no condition D capture exists in the repository or is known to me, and no campaign or condition D capture has been scored by any model. Known: the seed-17 results of both models (E-M3-CMP-1-logreg) and the held-out results (E-M3-CMP-3).

- The protocol reports "the same metrics for every other frozen model" and names `m3_frozen_models.json`, which holds seven models. `logreg_flow` and `logreg_bin2s` (`m3_frozen_logreg.json`, committed at 8dbaa5b) are added to that list, scored in the same run
  and written to the same files.
- They are **reported beside the registered result, without a verdict**. HD1 to HD4 and "passed" use the frozen 2 s TCN only. `summary.json` lists both under `added_later_without_verdict`.
- The common set stays the units on which the seven registered models have an output.

Clarified at the same time, both in the scorer and neither a rule change:

- "Within 16 s after" is the 8 units that start within 16 s after the attack ends. The scorer had 7.
- A value that equals its bound meets it (">=", "<="), also when rounding of `1 - tp/true` puts it 2e-17 beyond; the comparison has a tolerance of 1e-9. The same holds for the bounds of `m3_independent_protocol.md`.
