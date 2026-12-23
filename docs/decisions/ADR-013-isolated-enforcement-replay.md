# ADR-013: Replay may load rules inside a throwaway network namespace, nowhere else

Date: 2026-12-23. Status: **proposed**, waits for the project lead. Nothing may run under it before it is accepted. Would refine item 6 of ADR-011. (ADR-012 is on the branch `v2-ws3-mqtt-aware`.)

## Context

E-P4-4 asks what happens on the way from a capture to a firewall rule, above all when a part fails. ADR-011 says that no code path applies rules to a real firewall. The engine's rules have so far only been
checked to load (`gateway/enforcement/check_nft.sh`, in a namespace made by `unshare --net`); they were never applied while a replay ran.

## Decision proposed

1. One replay runner may load the policy engine's nftables output, only inside a network namespace that it made itself, with no interface but loopback, and that ends with the run.
2. Before every load it checks that it is not in the host's namespace and sees no real interface, as `check_nft.sh` does, and stops otherwise. It never uses root of the host: user and network namespace are created together.
3. Input is a recorded capture. No live traffic, no testbed network, no board.
4. The model still issues no command. The policy engine decides, the runner loads what the engine wrote.
5. A failure of model, extractor or nftables starts no new restriction. Old ones end by their own timeout in the kernel set, not by a later command. Each failure raises an operator alert.
6. Everything else in ADR-011 stays: live enforcement needs its own record, explicit approval and more evidence.

## Consequences

- The replay can show whether rules load, expire and are withdrawn, and whether benign captures start a restriction. It cannot show that traffic is really stopped on a gateway, nor any timing on edge hardware.
- A kernel fault could still reach the host, as with every container. The capture replay adds no privilege beyond what `check_nft.sh` already uses.

## Alternatives

Dry run only (does not show the failure cases of nftables). Rules in the testbed's gateway container (closer to use, but that container forwards traffic and has more privileges; too early).
