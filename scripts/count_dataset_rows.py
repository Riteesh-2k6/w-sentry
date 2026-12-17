"""Recount the dataset sizes the Dec 14 draft states, using the archived loader's sampling rule."""
import ast
import sys
from pathlib import Path

import pandas as pd

repo = Path(sys.argv[1])
src = (repo / "src/data/dataset_loader.py").read_text(encoding="utf-8")
tree = ast.parse(src)
ns = {"pd": pd}
# pull only the label maps and the sampler out of the loader, so nothing else (torch, sklearn) is imported
keep = [n for n in tree.body if (isinstance(n, ast.Assign) and any(getattr(t, "id", "").endswith("_LABEL_MAP") for t in n.targets))
        or (isinstance(n, ast.FunctionDef) and n.name == "_stratified_sample")]
exec(compile(ast.Module(body=keep, type_ignores=[]), "loader", "exec"), ns)
sample, CIC, EDGE, WSN = ns["_stratified_sample"], ns["CIC_LABEL_MAP"], ns["EDGE_LABEL_MAP"], ns["WSN_LABEL_MAP"]

w = pd.read_csv(repo / "data/raw/WSN-DS.csv")
w.columns = [c.strip() for c in w.columns]
print("WSN-DS rows", len(w), "mapped", int(w["Attack type"].astype(str).str.strip().map(WSN).notna().sum()))

c = pd.read_csv(repo / "data/raw/IoT_Intrusion.csv")
s = sample(c, "label", 200000, min_per_class=200)
m = s["label"].map(CIC).dropna().astype(int)
print("CIC IoT_Intrusion rows", len(c), "sampled", len(s), "mapped", len(m), dict(m.value_counts().sort_index()))

for f in ["ML", "DNN"]:
    e = pd.read_csv(repo / f"data/raw/{f}-EdgeIIoT-dataset.csv", low_memory=False)
    e["Attack_type"] = e["Attack_type"].astype(str).str.strip()
    se = sample(e, "Attack_type", 200000, min_per_class=200)
    me = se["Attack_type"].map(EDGE)
    print(f, "rows", len(e), "sampled", len(se), "mapped", int(me.notna().sum()),
          "MITM", int((se["Attack_type"] == "MITM").sum()), dict(me.dropna().astype(int).value_counts().sort_index()))
    if "tcp.ack_raw" in e:
        x = pd.to_numeric(e["tcp.ack_raw"], errors="coerce")
        print(f"  tcp.ack_raw max {x.max():.3g} std {x.std():.3g}")
