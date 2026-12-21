# scripts/

Host-side helpers. Everything here is runnable from the repo root on Windows or Linux.

- `python testbed/orchestration/run_experiment.py --scenario <name> --duration <s>`: one experiment, end to end.
- `python feature-extractor/python/flowmeter.py IN.pcap OUT.csv`: features from any libpcap file.
- `python feature-extractor/tests/test_flowmeter.py`: extractor self-check (no Docker).
