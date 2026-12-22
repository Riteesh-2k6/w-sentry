"""Size, work and peak memory of the nine frozen models. No timing: see latency.py for that.

python -m models.compare.footprint      writes experiments/results/E-M3-CMP-1/footprint.json

Memory (Windows only): each model gets a fresh process that has imported the same libraries. `load_and_predict_mb` is the peak private memory of the process minus its private memory just before the
checkpoint is read. NumPy and torch each reserve about 32 MB at their first matrix product or convolution, whatever its size; both are triggered before, and given as `library_buffers_mb`, so that they are not
charged to a model. `process_peak_mb` is the whole process, most of it Python, torch and scikit-learn.
"""
import argparse
import ctypes
import json
import os
import subprocess
import sys
import tempfile
from ctypes import wintypes
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "1")

import numpy as np  # noqa: E402
import torch  # noqa: E402

from models.common.config import REPO_ROOT, load_config  # noqa: E402
from models.compare import latency, logreg, m3  # noqa: E402

OUT = REPO_ROOT / "experiments/results/E-M3-CMP-1/footprint.json"
MB = 1024 * 1024


class Counters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in (
        "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]


def memory():
    """(private bytes now, peak private bytes, peak working set) of this process."""
    c, k = Counters(), ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    c.cb = ctypes.sizeof(c)
    if not k.K32GetProcessMemoryInfo(k.GetCurrentProcess(), ctypes.byref(c), c.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return c.PagefileUsage, c.PeakPagefileUsage, c.PeakWorkingSetSize


def child(path, task, x):
    torch.set_num_threads(1)
    X = np.load(x)
    start = memory()[0]
    a = np.ones((64, 192))
    a @ a.T
    with torch.no_grad():
        torch.nn.Conv1d(4, 4, 3)(torch.ones(2, 4, 9))
    before, peak_before, _ = memory()
    f = m3.Frozen(Path(path), task)
    if hasattr(f, "clf") and "n_jobs" in f.clf.get_params():
        f.clf.set_params(n_jobs=1)
    f.predict(X)
    _, peak, ws = memory()
    # if the imports peaked higher than now, the difference is only an upper bound
    print(json.dumps({"load_and_predict_mb": round((peak - before) / MB, 2), "upper_bound_only": peak == peak_before, "process_peak_mb": round(ws / MB, 1),
                      "library_buffers_mb": round((before - start) / MB, 1)}))


def main():
    cfg, frozen, _ = logreg.nine()
    sizes = {**json.loads(m3.FROZEN.read_text()), **json.loads(logreg.FROZEN.read_text())}
    u, rec = m3.units(latency.EXPS), {"note": __doc__.split("\n\n")[-1].strip(), "batch": 9, "models": {}}
    with tempfile.TemporaryDirectory() as tmp:
        for m, spec in cfg["models"].items():
            X, _, _ = m3.inputs(spec["data"], spec["model"]["family"], frozen[m, "binary", 0].scaler, latency.EXPS, u)
            x = os.path.join(tmp, f"{m}.npy")
            np.save(x, X[len(X) // 2:len(X) // 2 + rec["batch"]])  # nine inputs: one per device and 2 s step, the usual batch at the gateway
            for t in cfg["tasks"]:
                f, w = frozen[m, t, 0], sizes[f"{m}/{t}/s0"]
                r = rec["models"].setdefault(m, {"input_shape": list(X.shape[1:])})[t] = {"bytes": w["bytes"]}
                if hasattr(f, "net"):
                    r["parameters"], r["macs_per_input"] = sum(p.numel() for p in f.net.parameters()), latency.macs(f.net, X)
                elif hasattr(f.clf, "coef_"):
                    r["parameters"], r["macs_per_input"] = f.clf.coef_.size + f.clf.intercept_.size, f.clf.coef_.size
                else:
                    f.clf.set_params(n_jobs=1)
                    r["nodes_visited_per_input"], r["nodes"] = latency.nodes_visited(f.clf, X[::7])
                runs = [json.loads(subprocess.run([sys.executable, "-m", "models.compare.footprint", "--child", w["path"], t, x], cwd=REPO_ROOT, check=True, capture_output=True,
                                                  text=True, env={**os.environ, "PYTHONPATH": str(REPO_ROOT)}).stdout) for _ in range(3)]
                r["memory"] = {"load_and_predict_mb": float(np.median([q["load_and_predict_mb"] for q in runs])), "of_three": [q["load_and_predict_mb"] for q in runs],
                               "upper_bound_only": any(q["upper_bound_only"] for q in runs), "process_peak_mb": float(np.median([q["process_peak_mb"] for q in runs])),
                               "library_buffers_mb": float(np.median([q["library_buffers_mb"] for q in runs]))}
                print(f"{m:13s} {t:10s} {r['bytes']:8d} B  {r.get('parameters', r.get('nodes')):6d} {'par' if 'parameters' in r else 'nodes'}  "
                      f"{r.get('macs_per_input', r.get('nodes_visited_per_input')):8.0f} {'MAC' if 'parameters' in r else 'visits'}  {r['memory']}", flush=True)
    m3.write_json(OUT, rec)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--child", nargs=3, metavar=("CHECKPOINT", "TASK", "INPUTS"), help="internal: measure one model in this process")
    a = ap.parse_args()
    child(*a.child) if a.child else main()
