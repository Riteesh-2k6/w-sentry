"""ADR-009 guards: no identity field reaches a model (D3.3); identity alone must not explain the labels (D3.4).
Run: python -m pytest models/tests -q"""
import json

import numpy as np
import pytest

from models.audit import identity as I
from models.common import data as D
from models.common.config import REPO_ROOT, load_config

SCHEMAS = sorted(p.stem.split("_v")[1] for p in (REPO_ROOT / "feature-extractor/schema").glob("flow_schema_v*.json"))
E = ("exp_20261221T111528Z_benign_all_devices", "exp_20261221T111852Z_attack_syn_flood", "exp_20261221T112217Z_attack_port_scan")
have_data = all((REPO_ROOT / "dataset/processed" / e / "flows.csv").exists() for e in E)


@pytest.mark.parametrize("version", SCHEMAS)
def test_feature_role_columns_carry_no_identity(version):
    schema = I.load_schema(version)
    feats = [f["name"] for f in schema["fields"] if f["role"] == "feature"]
    assert I.violations(feats, schema) == []
    assert {"ip_a", "ip_b", "port_a", "port_b", "flow_id", "start_ts", "end_ts"} <= I.identity_fields(schema)
    assert set(I.CATEGORICAL_IDENTITY_RISK) <= set(feats)  # tagged, still features, removable by the audit


def test_loader_features_are_exactly_the_feature_role():
    schema = I.load_schema(D.SCHEMA["version"])
    assert D.FEATURES == [f["name"] for f in schema["fields"] if f["role"] == "feature"]
    assert I.check_features(D.FEATURES, schema) == D.FEATURES
    for leak in ("ip_a", "device_id", "start_ts", "src_mac", "exp_id"):
        with pytest.raises(ValueError):
            I.check_features(D.FEATURES + [leak], schema)


def test_no_config_feeds_a_device_embedding():
    for p in (REPO_ROOT / "experiments/configs").glob("*.json"):
        assert json.loads(p.read_text()).get("model", {}).get("device_dim", 0) == 0, \
            f"{p.name}: device embedding is an identity input; needs the ADR-009 identity controls first"


@pytest.mark.skipif(not have_data, reason="flows.csv for E001-E003 not extracted")
def test_scaler_and_matrix_width_equal_feature_count():
    data = D.prepare(load_config(REPO_ROOT / "experiments/configs/smoke1_baselines.json"))
    assert data["features"] == D.FEATURES and data["scaler"].n_features_in_ == len(D.FEATURES)
    for s in data["splits"].values():
        assert s["F"].shape[1] == len(D.FEATURES) and s["X"].shape[-1] == len(D.FEATURES)
        assert D.window_aggregate(s["X"]).shape[1] == 5 * len(D.FEATURES)


@pytest.mark.skipif(not have_data, reason="flows.csv for E001-E003 not extracted")
@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "Known leak (ADR-009, registry E-AUDIT-1): one attacker container sends every attack flow (its only benign flows are ARP), so device_id "
    "or the IP pair alone gives binary macro-F1 0.98-1.0. Remove this xfail when Member 1's captures (attacker benign "
    "traffic, attacks from a benign device, branch v2-ws1-attacks) are in the splits; strict=True fails on an unexpected pass."))
def test_identity_alone_does_not_explain_labels():
    from models.audit.identity_explains_labels import run
    cfg = load_config(REPO_ROOT / "experiments/configs/audit_identity.json")
    res = run(cfg)
    leaks = {k: v["max_macro_f1"] for k, v in res.items() if v.get("identity_explains_labels")}
    assert not leaks, f"identity-only macro-F1 above {cfg['max_identity_macro_f1']}: {leaks}"
