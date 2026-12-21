"""Config loading and seed control. Configs are plain JSON in experiments/configs/."""
import json
import os
import random
from pathlib import Path

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_config(path):
    path = Path(path)
    cfg = json.loads(path.read_text())
    cfg["_config_path"] = str(path.relative_to(REPO_ROOT)) if path.is_absolute() and REPO_ROOT in path.parents else str(path)
    cfg.setdefault("seed", 0)
    return cfg


def set_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    os.environ["PYTHONHASHSEED"] = str(seed)
    try:
        import torch
        torch.manual_seed(seed)
        torch.use_deterministic_algorithms(True, warn_only=True)
    except ImportError:
        pass
