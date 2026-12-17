"""
Edge-IIoTset shortcut-column ablation for the paper: reruns step 0 or exp 4 with the
sequence, acknowledgement, checksum and transaction-id columns also excluded. Audits of
Edge-IIoTset name these as capture shortcuts (see docs/NOVELTY_REVIEW.md, section 1).

usage: python scripts/run_edge_noshortcut.py step0 --datasets edge --out data/processed/step0_noshortcut
       python scripts/run_edge_noshortcut.py exp4 --datasets edge --models rf xgb --out data/processed/exp4_noshortcut
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.data.full_features import DATASETS  # noqa: E402

SHORTCUTS = ["tcp.seq", "tcp.ack", "tcp.ack_raw", "tcp.checksum", "icmp.checksum", "icmp.seq_le", "mbtcp.trans_id"]
DATASETS["edge"]["exclude"] = DATASETS["edge"]["exclude"] + SHORTCUTS  # load() reads this dict on every call

which = sys.argv.pop(1)
import run_exp4_unknown  # noqa: E402
import run_step0  # noqa: E402

{"step0": run_step0, "exp4": run_exp4_unknown}[which].main()
