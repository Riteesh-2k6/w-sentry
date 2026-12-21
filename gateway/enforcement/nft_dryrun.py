"""Enforcement (L5) dry run: renders nftables commands for a PolicyDecision, executes nothing.

Table `inet iotv2` holds one set per action with `flags timeout`; a decision becomes a set
element whose timeout equals `duration_s`, so recovery is the kernel's job. Allowlisted
devices and the gateway's own addresses are refused here as well as in the policy layer
(defence in depth, ADR-005). `apply()` returns an EnforcementResult and never calls nft.

Usage: python gateway/enforcement/nft_dryrun.py decisions.jsonl [--bootstrap]
       --bootstrap prints the table/set/chain script once; then one command block per decision.
"""
import json
import re
import sys

TABLE = "inet iotv2"
SETS = {"log_only": "logged", "rate_limit": "limited", "block_temp": "blocked",
        "isolate_device": "isolated"}
RATE_LIMIT = "10/second"
IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")


def bootstrap():
    """Idempotent setup script (nft -f). Run once at gateway start."""
    lines = [f"add table {TABLE}"]
    for name in SETS.values():
        lines.append(f"add set {TABLE} {name} {{ type ipv4_addr; flags timeout; }}")
    lines.append(f"add chain {TABLE} forward {{ type filter hook forward priority 0; policy accept; }}")
    lines += [
        f'add rule {TABLE} forward ip saddr @isolated drop',
        f'add rule {TABLE} forward ip daddr @isolated drop',
        f'add rule {TABLE} forward ip saddr @blocked drop',
        f'add rule {TABLE} forward ip saddr @limited limit rate over {RATE_LIMIT} drop',
        f'add rule {TABLE} forward ip saddr @logged log prefix "iotv2-observe " ',
    ]
    return lines


def render(decision):
    """nft commands for one decision (empty for allow). Raises ValueError on bad input."""
    action = decision.get("action")
    if action == "allow":
        return []
    if action not in SETS:
        raise ValueError(f"action not on the menu: {action!r}")
    ip = decision.get("src_ip")
    if not ip or not IPV4.match(ip):
        raise ValueError(f"no usable IPv4 source for decision {decision.get('decision_id')}")
    timeout = int(decision.get("duration_s") or 0)
    if timeout <= 0:
        raise ValueError(f"{action} needs duration_s > 0")
    return [f"add element {TABLE} {SETS[action]} {{ {ip} timeout {timeout}s }}"]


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
    if cmds and (decision.get("src_ip") in protected or decision.get("device_id") in protected):
        res["error"] = f"refused: {decision.get('device_id')} ({decision.get('src_ip')}) is protected"
        return res
    res["commands"] = cmds
    return res


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--bootstrap" in argv:
        print("\n".join(bootstrap()))
        argv = [a for a in argv if a != "--bootstrap"]
    if not argv:
        return
    with open(argv[0], encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if rec.get("header"):
                continue
            d = rec.get("decision", rec)
            r = apply(d)
            for c in r["commands"]:
                print(c)
            if r["error"]:
                print(f"# {d.get('decision_id')}: {r['error']}", file=sys.stderr)


if __name__ == "__main__":
    main()
