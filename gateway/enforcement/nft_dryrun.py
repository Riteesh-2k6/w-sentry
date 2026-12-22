"""Enforcement (L5) dry run: renders nftables commands for a PolicyDecision, executes nothing.

Table `inet iotv2` holds one set per action with `flags timeout`; a decision becomes a set
element whose timeout equals `duration_s`, so recovery is the kernel's job. A rollback removes
the address from every set. Allowlisted devices and the gateway's own addresses are refused here
as well as in the policy layer (defence in depth, ADR-005). `apply()` returns an EnforcementResult
and never calls nft: there is no code path that changes a real firewall (ADR-011).

Usage: python gateway/enforcement/nft_dryrun.py --bootstrap          the table, sets and chain
       python gateway/enforcement/nft_dryrun.py LOG --decision ID    one decision that is still in force
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from policy.engine import MAX_DURATION_S, host_address  # noqa: E402

TABLE = "inet iotv2"
SETS = {"log_only": "logged", "rate_limit": "limited", "block_temp": "blocked",
        "isolate_device": "isolated"}
RATE_LIMIT = "10/second"
REFUSED = ("R-MALFORMED", "R-ADDRESS", "R-LATE", "R-CLOCK", "R-IMPAIRED", "R-ROLLBACK-FAILED", "R-OPERATOR-ROLLBACK")   # their ts is not log time


def bootstrap():
    """Idempotent setup script (nft -f). A second run keeps the live elements and does not double the rules."""
    lines = [f"add table {TABLE}"]
    for name in SETS.values():
        lines.append(f"add set {TABLE} {name} {{ type ipv4_addr; flags timeout; }}")
    lines.append(f"add chain {TABLE} forward {{ type filter hook forward priority 0; policy accept; }}")
    lines.append(f"flush chain {TABLE} forward")
    lines += [
        f'add rule {TABLE} forward ip saddr @isolated drop',
        f'add rule {TABLE} forward ip daddr @isolated drop',
        f'add rule {TABLE} forward ip saddr @blocked drop',
        f'add rule {TABLE} forward ip saddr @limited limit rate over {RATE_LIMIT} drop',
        f'add rule {TABLE} forward ip saddr @logged log prefix "iotv2-observe " ',
    ]
    return lines


def render(decision):
    """nft commands for one decision, one transaction (empty for allow, and when nothing changes: enforce false).
    Raises ValueError on bad input.

    `add` before `delete` makes the delete succeed when the element is absent; `add` after it is needed
    because adding a present element does not renew its timeout on older kernels."""
    action, release, enforce = decision.get("action"), decision.get("release", False), decision.get("enforce", True)
    if not isinstance(action, str) or (action != "allow" and action not in SETS):
        raise ValueError(f"action not on the menu: {action!r}")
    if not isinstance(release, bool) or not isinstance(enforce, bool) or (release and action != "allow"):
        raise ValueError("enforce and release must be true or false, and only an allow decision can release")
    if not release and (action == "allow" or not enforce):
        return []
    ip = host_address(decision.get("src_ip"), f"decision {decision.get('decision_id')}: src_ip")
    if release:
        return [f"{verb} element {TABLE} {name} {{ {ip} }}" for name in SETS.values() for verb in ("add", "delete")]
    timeout = decision.get("duration_s")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1 <= timeout <= MAX_DURATION_S:
        raise ValueError(f"{action} needs 1 <= duration_s <= {MAX_DURATION_S}, got {str(timeout)[:40]}")
    add = f"add element {TABLE} {SETS[action]} {{ {ip} timeout {int(timeout)}s }}"
    return [add, f"delete element {TABLE} {SETS[action]} {{ {ip} }}", add]


def apply(decision, protected=(), dry_run=True):
    """Return an EnforcementResult. Only dry_run=True is implemented; nothing is executed."""
    res = {"decision_id": decision.get("decision_id"), "applied": False, "rule_handle": None,
           "error": None, "dry_run": True, "commands": []}
    if not dry_run:
        res["error"] = "live enforcement not implemented; dry run only"
        return res
    try:
        cmds = render(decision)
    except ValueError as e:
        res["error"] = str(e)
        return res
    if cmds and not decision.get("release") and (decision.get("src_ip") in protected or decision.get("device_id") in protected):
        res["error"] = f"refused: {decision.get('device_id')} ({decision.get('src_ip')}) is protected"
        return res
    res["commands"] = cmds
    return res


def current(path, decision_id):
    """(decision, protected list) from an engine log. Raises ValueError unless the decision is still in force at the end of the log."""
    with open(path, encoding="utf-8") as fh:
        header = json.loads(fh.readline())
        if not header.get("header"):
            raise ValueError(f"{path} has no engine header, so the protected devices are unknown")
        lines = [json.loads(line) for line in fh]
    log = [x["decision"] for x in lines]
    # arrival time if there is one, else the time of a record the engine used
    times = [x["now"] if isinstance(x.get("now"), float) else x["decision"]["ts"] if x["decision"]["rule"] not in REFUSED else None for x in lines]
    d = next((x for x in log if x["decision_id"] == decision_id), None)
    if d is None:
        raise ValueError(f"no decision {decision_id} in {path}")
    later = next((x for x in log[log.index(d) + 1:] if x["device_id"] == d["device_id"] and x["enforce"]), None)
    end = max((t for t in times if t is not None), default=0)
    if later:
        raise ValueError(f"{decision_id} is history: {later['decision_id']} changed {d['device_id']} after it")
    if d["enforce"] and not d.get("release") and times[log.index(d)] + d["duration_s"] <= end:
        raise ValueError(f"{decision_id} is history: it ended before the last record of the log")
    return d, set(header["config"]["allowlist"])


def main(argv=None):
    ap = argparse.ArgumentParser(description="Print nftables text; nothing is executed.")
    ap.add_argument("log", nargs="?", help="engine log")
    ap.add_argument("--decision", help="the one decision to render, e.g. d00000009; a log is a history, not a script")
    ap.add_argument("--bootstrap", action="store_true", help="print the table, sets and chain")
    a = ap.parse_args(argv)
    if a.bootstrap:
        print("\n".join(bootstrap()))
    if a.log:
        if not a.decision:
            ap.error("a log is a history: name one decision with --decision (monitoring/replay.py --render lists all as comments)")
        try:
            d, protected = current(a.log, a.decision)
        except ValueError as e:
            ap.error(str(e))
        r = apply(d, protected)
        if r["error"]:
            ap.error(r["error"])
        print("\n".join(r["commands"]))


if __name__ == "__main__":
    main()
