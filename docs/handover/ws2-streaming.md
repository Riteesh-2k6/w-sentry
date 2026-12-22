# Handover: WS2 streaming extractor (2026-12-22)

Branch `v2-ws2-streaming-extractor`, no PR opened. Numbers and limits: `feature-extractor/README.md` ("Large captures", "Performance"), registry B002.

- `feature-extractor/python/flowmeter.py`: `FlowTable` expires idle flows eagerly (LRU order), spills ended flows to a temporary SQLite table and yields them in the old flow_id order from `results()` (replaces `flush()` and `records`). Schema and extractor version stay 0.2.0: output is unchanged.
- `timebins.py` uses `FlowTable.add()`'s returned flow and `results()`; its `_Table` subclass is gone. It still holds one list entry per packet, so it is for testbed-sized captures only.
- Test: `feature-extractor/tests/test_streaming.py`.
- Open: a live gateway path needs rows emitted as flows end (ids are only final at end of capture); nothing over 381 MB has been run; `scripts/iot23_compare_flows.py` still has no ICMP rule.
