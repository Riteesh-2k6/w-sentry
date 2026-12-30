"""AI firewall, one capture end to end (dry run): packets -> flows -> 2 s bins -> frozen TCN -> policy engine -> nftables text that is printed, never run.

This is an exploratory DRY RUN on a recorded capture (its split part is printed in the header). It is
not a new detection result and not a real-time measurement (same basis as monitoring/replay_captures.py). The
model names no action (ADR-005), a single confident bin never blocks, and no code path here touches a
real firewall (ADR-011). The clock is the end of each 2 s bin.

    PYTHONPATH=. python gateway/demo_firewall.py                       # default capture (a port scan in no scored split)
    PYTHONPATH=. python gateway/demo_firewall.py --exp <exp_id>        # any allowed capture
    PYTHONPATH=. python gateway/demo_firewall.py --list                # allowed captures that contain an attack
    PYTHONPATH=. python gateway/demo_firewall.py --show-ruleset        # also print the nftables table it would install

Use the anaconda interpreter (C:/ProgramData/anaconda3/python.exe): the pipeline needs torch.
"""
import argparse
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "gateway", ROOT / "feature-extractor/python"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from monitoring.replay_captures import (ENGINEERING, GATEWAY_UPSTREAM, check_allowed,  # noqa: E402
                                        events_of, load_rows, manifest_path)
from inference.tcn_adapter import TcnAdapter  # noqa: E402
from policy.engine import PolicyEngine, inventory_from_manifest, protected_from_manifest  # noqa: E402
from enforcement.nft_dryrun import apply as nft_apply, bootstrap  # noqa: E402

DEFAULT_EXP = "exp_20261222T042651Z_attack_port_scan_v3"  # in no part of any scored split (replay_captures.EXTRA)
DEFAULT_RUN = "h1a_multiclass_s0"                          # a frozen, registered E-M3-TCN-8 checkpoint
STAGE = {"R-EVID-1": "observe", "R-EVID-ALERT": "alert", "R-EVID-LIMIT": "rate_limit", "R-EVID-ISOLATE": "isolate_device"}


def adapter_for(run):
    base = ROOT / "experiments/results/E-M3-TCN-8" / run / "metrics.json"
    ckpt = ROOT / "models/tcn/checkpoints/E-M3-TCN-8" / f"{run}.pt"
    return TcnAdapter(base, ckpt)


def list_captures():
    """Allowed captures that have processed data and an attack window."""
    import json
    out = []
    for d in sorted((ROOT / "dataset/processed").iterdir()):
        exp = d.name
        try:
            check_allowed(exp)
        except Exception:
            continue
        m = manifest_path(exp)
        if not m.exists() or not (d / "flows_labelled.csv").exists():
            continue
        man = json.loads(m.read_text())
        att = sorted({w["label"] for w in man.get("label_windows", []) if w.get("label") and w["label"] != "benign"})
        if att:
            out.append((exp, ",".join(att)))
    return out


def p_of(ev):
    if "binary" in ev:
        return ev["binary"]["p_attack"]
    return None


def split_part(exp):
    """Which part of the identity_phase3b_h1a split the capture is in. The frozen model trained on 'train'."""
    import json
    try:
        s = json.loads((ROOT / "experiments/splits/identity_phase3b_h1a.json").read_text())["splits"]
    except Exception:
        return "unknown"
    for part in ("train", "val", "test"):
        if exp in s[part]["exp_ids"]:
            return part
    return "in no scored split"


def run(exp, run_name, show_ruleset, illustrate=False):
    lines = []
    def emit(s=""):
        lines.append(s)
        print(s)

    adapter = adapter_for(run_name)
    rows, attack = load_rows(exp, ROOT)
    events, _forced, _conf = events_of(adapter, rows)
    man = manifest_path(exp)
    protected = protected_from_manifest(man) | {GATEWAY_UPSTREAM}
    # Illustration mode uses the p>=0.85, span 2 s, limit 2, isolate 4 cell of replay_captures'
    # sensitivity grid (E-M4-3): each 2 s bin becomes its own disjoint evidence unit, so the full
    # escalation ladder (to a DROP) is visible on a short capture. NON-DEFAULT; the registered
    # default (span 16 s) does not auto-block a short burst.
    overrides = {"evidence_span_s": 2.0, "limit_units": 2, "isolate_units": 4} if illustrate else {}
    eng = PolicyEngine(protected, ENGINEERING, inventory=inventory_from_manifest(man), **overrides)

    timeline = []
    for label, ev in events:
        if illustrate:
            ev = {**ev, "window": {**ev["window"], "start_ts": ev["ts"]}}  # shrink window to its end (every_bin)
        d = eng.handle(ev)
        r = nft_apply(d, eng.allowlist)
        assert not r.get("applied") and not r.get("error"), r  # dry-run invariant: nothing enforced, no render error
        timeline.append((label, ev, d, r.get("commands", []), r.get("error")))
    restricted_end = sorted(eng.restricted())
    eng.close()

    emit("=" * 78)
    emit("W-SENTRY AI firewall -- end-to-end DRY RUN (nothing is enforced)")
    emit("=" * 78)
    emit(f"capture        : {exp}")
    part = split_part(exp)
    emit(f"split part     : {part}  ({'the frozen model was TRAINED on this capture' if part == 'train' else 'not used to train the frozen model'})")
    emit(f"model          : E-M3-TCN-8/{run_name} (frozen; sha256 {adapter.sha256[:12]}...)")
    emit(f"pipeline       : pcap -> flows (flowmeter) -> 2 s bins -> TCN -> policy engine -> nftables (dry run)")
    if illustrate:
        emit(f"mode           : ILLUSTRATION (every 2 s bin is one evidence unit; NON-DEFAULT, shows the full ladder)")
    emit(f"bins (events)  : {len(events)} across {len({r['device_id'] for r in rows})} devices")
    if attack:
        emit(f"attack (truth) : {attack['family']} from {attack['device']}, "
             f"{round(attack['end'] - attack['start'], 1)} s (ground truth from the attacker log, not the model)")
    emit("")
    emit("Escalation on the attacking device (relative to attack start):")
    emit(f"  {'t+s':>7}  {'device':<20} {'p_attack':>8}  {'rule':<14} {'action':<15} nft")
    emit("  " + "-" * 72)

    first = {}
    benign_restrictions = 0
    total_cmds = 0
    shown = 0
    for label, ev, d, cmds, err in timeline:
        dev = d["device_id"]
        rule = d.get("rule", "")
        action = d.get("action", "")
        enforce = d.get("enforce", False)
        restricts = enforce and action in ("rate_limit", "block_temp", "isolate_device")
        total_cmds += len(cmds)
        if label and attack and dev == attack["device"]:
            stage = STAGE.get(rule)
            if stage:
                first.setdefault("observe", round(d["ts"] - attack["start"], 2))
                first.setdefault(stage, round(d["ts"] - attack["start"], 2))
        if label == 0 and restricts:
            benign_restrictions += 1
        # show the attack-device rows that carry a rule or an enforcing action, capped
        interesting = (label or restricts) and (rule in STAGE or cmds)
        if interesting and shown < 24:
            t = round(d["ts"] - attack["start"], 2) if attack else round(d["ts"], 2)
            p = p_of(ev)
            ps = f"{p:.3f}" if p is not None else "(abstain)"
            tag = cmds[0].split("{")[0].strip() if cmds else ("" if action == "allow" else action)
            emit(f"  {t:>7}  {dev:<20} {ps:>8}  {rule:<14} {action:<15} {tag}")
            shown += 1

    emit("")
    emit("Outcome:")
    if attack:
        for stage in ("observe", "alert", "rate_limit", "isolate_device"):
            v = first.get(stage)
            emit(f"  reached {stage:<15}: {('+' + str(v) + ' s after attack start') if v is not None else 'not reached'}")
    emit(f"  benign bins that triggered a restriction : {benign_restrictions}")
    emit(f"  devices restricted at end of capture     : {restricted_end or 'none'}")
    emit(f"  nftables commands that WOULD be issued   : {total_cmds} (none executed)")
    emit("")
    emit("NOTE: dry run on a recorded capture (see split part above); exploratory, not a detection or")
    emit("      real-time claim. A single confident bin never blocks; the model proposes evidence,")
    emit("      the policy engine decides.")
    if illustrate:
        emit("      ILLUSTRATION thresholds are NON-DEFAULT; the registered default does not auto-block a short burst.")

    if show_ruleset:
        emit("")
        emit("nftables table the gateway would install (bootstrap, dry run):")
        for b in bootstrap():
            emit(f"  {b}")

    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--exp", default=DEFAULT_EXP)
    ap.add_argument("--run", default=DEFAULT_RUN, help="E-M3-TCN-8 checkpoint name, e.g. h1a_multiclass_s0")
    ap.add_argument("--list", action="store_true", help="list allowed captures that contain an attack, then exit")
    ap.add_argument("--show-ruleset", action="store_true")
    ap.add_argument("--illustrate-escalation", action="store_true",
                    help="NON-DEFAULT: count each 2 s bin as one evidence unit so the full observe->rate_limit->isolate ladder (a rendered DROP) is visible on a short capture")
    ap.add_argument("--save", metavar="PATH", help="also write the report text here")
    a = ap.parse_args(argv)
    if a.list:
        for exp, fams in list_captures():
            print(f"{exp:<48} {fams}")
        return
    check_allowed(a.exp)
    text = run(a.exp, a.run, a.show_ruleset, a.illustrate_escalation)
    if a.save:
        Path(a.save).parent.mkdir(parents=True, exist_ok=True)
        Path(a.save).write_text(text, newline="\n")


if __name__ == "__main__":
    main()
