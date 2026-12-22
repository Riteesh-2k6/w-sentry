"""Replay a decision log without a model and check the engine reproduces it.

The log written by gateway/policy/engine.py starts with a header line (engine config) and
then one line per decision with the record that produced it. Replay rebuilds the engine
from the header, feeds every line's record in order, and compares each new decision with the logged one, field by field.

Usage: python gateway/monitoring/replay.py decisions.jsonl [--render]
Exit 0 when every decision matches, 1 otherwise. --render also lists the dry-run nft
commands as comments: they belong to the time of each decision and must not be loaded later.
"""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from policy.engine import PolicyEngine, __version__, log_lines  # noqa: E402
from enforcement.nft_dryrun import apply  # noqa: E402


def replay(path, render=False, out=sys.stdout):
    entries = log_lines(path)
    header = next(entries)[1]
    if header["engine_version"] != __version__:
        raise SystemExit(f"{path} was written by engine {header['engine_version']}, this is {__version__}: check out that version to replay it")
    eng = PolicyEngine.from_config(header["config"])
    mismatches, counts = 0, Counter()
    for no, entry in entries:
        logged, new = entry["decision"], eng.handle(entry["record"], entry.get("now"))
        counts[new["action"]] += 1
        if new != logged:
            mismatches += 1
            diff = {k: (logged.get(k), new.get(k)) for k in set(logged) | set(new) if logged.get(k) != new.get(k)}
            print(f"MISMATCH line {no}: {diff}", file=out)
        if render:
            for c in apply(new, eng.allowlist)["commands"]:
                print(f"# {new['decision_id']} ts {new['ts']}: {c}", file=out)
    return {"decisions": sum(counts.values()), "mismatches": mismatches, "by_action": dict(counts)}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    summary = replay(argv[0], render="--render" in argv)
    print(json.dumps(summary), file=sys.stderr)
    sys.exit(1 if summary["mismatches"] else 0)


if __name__ == "__main__":
    main()
