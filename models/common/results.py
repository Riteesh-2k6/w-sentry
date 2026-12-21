"""Results writer: experiments/results/<exp_id>/<model_name>/{metrics.json, config.json, split.json}."""
import hashlib
import json
import platform
import subprocess
import time
from pathlib import Path

from .config import REPO_ROOT


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git_commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip()
    except Exception:
        return None


def write_results(cfg, data, model_name, metrics, checkpoint=None, extra=None):
    out = REPO_ROOT / "experiments/results" / cfg["exp_id"] / model_name
    out.mkdir(parents=True, exist_ok=True)
    cfg_clean = {k: v for k, v in cfg.items() if not k.startswith("_")}
    (out / "config.json").write_text(json.dumps(cfg_clean, indent=2))
    (out / "split.json").write_text(json.dumps(data["split"], indent=2))
    record = {
        "exp_id": cfg["exp_id"], "model": model_name, "seed": cfg["seed"], "status": cfg.get("status", "smoke"),
        "note": cfg.get("note", ""), "config_path": cfg.get("_config_path"), "split_path": cfg["data"]["split"],
        "schema_version": data.get("schema_version", "0.1.0"), "git_commit": git_commit(), "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": platform.python_version(),
        "data": {"features": data["features"], "labels": data["labels"], "window": data["window"],
                 "counts": {k: v["counts"] for k, v in data["splits"].items()}},
        "checkpoint": {"path": str(Path(checkpoint).relative_to(REPO_ROOT)), "sha256": sha256(checkpoint)} if checkpoint else None,
        "metrics": metrics,
    }
    if extra:
        record.update(extra)
    (out / "metrics.json").write_text(json.dumps(record, indent=2, default=float))
    return out / "metrics.json"


def checkpoint_dir(cfg, family):
    d = REPO_ROOT / "models" / family / "checkpoints" / cfg["exp_id"]
    d.mkdir(parents=True, exist_ok=True)
    return d
