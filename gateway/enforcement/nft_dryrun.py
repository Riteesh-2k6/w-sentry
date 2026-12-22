"""Enforcement (L5) dry run: renders nftables commands for a PolicyDecision, executes nothing.

Table `inet iotv2` holds one set per action with `flags timeout`; a decision becomes a set
element whose timeout equals `duration_s`, so recovery is the kernel's job. A rollback removes
the address from every set. Allowlisted devices and the gateway's own addresses are refused here
as well as in the policy layer (defence in depth, ADR-005). `apply()` returns an EnforcementResult
and never calls nft: there is no code path that changes a real firewall (ADR-011).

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
IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\Z")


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
    action, release = decision.get("action"), decision.get("release") is True
    if action != "allow" and action not in SETS:
        raise ValueError(f"action not on the menu: {action!r}")
    if not release and (action == "allow" or decision.get("enforce") is False):
        return []
    ip = decision.get("src_ip")
    if not ip or not IPV4.match(ip):
        raise ValueError(f"no usable IPv4 source for decision {decision.get('decision_id')}")
    if release:
        return [f"{verb} element {TABLE} {name} {{ {ip} }}" for name in SETS.values() for verb in ("add", "delete")]
    timeout = int(decision.get("duration_s") or 0)
    if timeout <= 0:
        raise ValueError(f"{action} needs duration_s > 0")
    add = f"add element {TABLE} {SETS[action]} {{ {ip} timeout {timeout}s }}"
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


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--bootstrap" in argv:
        print("\n".join(bootstrap()))
        argv = [a for a in argv if a != "--bootstrap"]
    if not argv:
        return
    protected = set()
    with open(argv[0], encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if rec.get("header"):
                protected = set(rec["config"]["allowlist"])
                continue
            d = rec.get("decision", rec)
            r = apply(d, protected)
            for c in r["commands"]:
                print(c)
            if r["error"]:
                print(f"# {d.get('decision_id')}: {r['error']}", file=sys.stderr)


if __name__ == "__main__":
    main()
