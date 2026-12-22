"""Regression: results records carry the schema version of the data they were trained on
(the writer used to hard-code "0.1.0"). Run: <venv>/python -m pytest models/tests -q"""
import json

import pytest

from models.common import data as D
from models.common import results as R

CFG = {"exp_id": "exp_test_schema", "seed": 0, "data": {"split": "x.json"}}


def fake(schema_version):
    return {"split": {}, "features": ["f"], "labels": ["benign"], "window": {"n": 1, "stride": 1},
            "splits": {"train": {"counts": {}}}, "schema_version": schema_version}


def written(tmp_path, monkeypatch, data):
    monkeypatch.setattr(R, "REPO_ROOT", tmp_path)
    return json.loads(R.write_results(CFG, data, "m", {}).read_text())["schema_version"]


def test_writer_records_the_schema_version_of_the_data(tmp_path, monkeypatch):
    assert written(tmp_path, monkeypatch, fake(D.SCHEMA["version"])) == D.SCHEMA["version"]  # flow config
    assert written(tmp_path, monkeypatch, fake("timebin 0.1.0")) == "timebin 0.1.0"  # timebin config


E001, E002, E003 = ("exp_20261221T111528Z_benign_all_devices", "exp_20261221T111852Z_attack_syn_flood",
                    "exp_20261221T112217Z_attack_port_scan")
have_flows = all((D.REPO_ROOT / "dataset/processed" / e / "flows.csv").exists() for e in (E001, E002, E003))


@pytest.mark.skipif(not have_flows, reason="flows.csv for E001-E003 not extracted")
def test_flow_loader_sets_the_flow_schema_version():
    cfg = {"data": {"split": "experiments/splits/smoke1_capture_time.json", "window_n": 8, "window_stride": 4}}
    assert D.prepare(cfg)["schema_version"] == D.SCHEMA["version"] == "0.1.0"
