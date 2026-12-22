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


P2 = ("exp_20261221T143210Z_attack_syn_flood", "exp_20261221T143914Z_attack_flood_udp", "exp_20261221T144333Z_attack_flood_icmp",
      "exp_20261221T145833Z_attack_scan_host", "exp_20261221T145001Z_attack_mqtt_auth_abuse",
      "exp_20261221T145255Z_attack_mqtt_topic_abuse", "exp_20261221T145533Z_attack_from_plug_syn_flood")
have_p2 = have_data and all((REPO_ROOT / "dataset/processed" / e / "flows.csv").exists() for e in P2)
P3 = json.loads((REPO_ROOT / "experiments/configs/audit_identity_phase3.json").read_text())["pooled"]
have_p3 = all((REPO_ROOT / "dataset/processed" / e / "flows.csv").exists() for e in P3)
P3B = json.loads((REPO_ROOT / "experiments/configs/audit_identity_phase3b.json").read_text())["pooled"]
have_p3b = all((REPO_ROOT / "dataset/processed" / e / "flows.csv").exists() for e in P3B)
IDENTITY_CONFIGS = [
    pytest.param("audit_identity.json", marks=[
        pytest.mark.skipif(not have_data, reason="flows.csv for E001-E003 not extracted"),
        pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
            "Known leak (ADR-009, registry E-AUDIT-1): one attacker container sends every attack flow of E002/E003 (its only "
            "benign flows are ARP), so device_id or the IP pair alone gives binary macro-F1 0.98-1.0. These phase-1 splits "
            "stay recorded as the baseline; the phase-2 splits are the second parameter."))], id="phase1"),
    pytest.param("audit_identity_phase2.json", marks=[
        pytest.mark.skipif(not have_p2, reason="flows.csv for the E-WS1 captures not extracted"),
        pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
            "Still leaking on every identity_phase2_* split (registry E-AUDIT-3): attacker-01 and smart-plug-01 now carry both "
            "labels, but attack flows outnumber their benign flows 19:1 and 26:1, and the plug's target pair and every scan_host "
            "sweep pair are attack-only, so max binary macro-F1 is 0.78-0.85 (> 0.7). Needs captures, not a split change: "
            "docs/handover/ws3-identity-splits.md, blockers for Member 1. strict=True fails on an unexpected pass."))], id="phase2"),
    # Phase-3 captures (E-AUDIT-5): same threshold and method, no xfail. Every attack IP pair has more benign than attack flows.
    pytest.param("audit_identity_phase3.json", marks=pytest.mark.skipif(not have_p3, reason="flows.csv for the phase-3 captures not extracted"), id="phase3"),
    # E-AUDIT-7: phase-3 captures only (the 12 _v3 runs replace the phase-2 ones). Passes, but the scan_host sweep pairs are
    # attack-majority (3 attack, 2 benign flows each) in the device- and family-held-out training parts.
    pytest.param("audit_identity_phase3b.json", marks=pytest.mark.skipif(not have_p3b, reason="flows.csv for the phase-3b captures not extracted"), id="phase3b"),
]


@pytest.mark.parametrize("config", IDENTITY_CONFIGS)
def test_identity_alone_does_not_explain_labels(config):
    from models.audit.identity_explains_labels import run
    cfg = load_config(REPO_ROOT / "experiments/configs" / config)
    res = run(cfg)
    leaks = {k: v["max_macro_f1"] for k, v in res.items() if v.get("identity_explains_labels")}
    assert not leaks, f"identity-only macro-F1 above {cfg['max_identity_macro_f1']}: {leaks}"


def test_every_identity_config_keeps_the_same_threshold_and_views():
    """The controls are captures and splits; the bar never moves (ADR-009)."""
    cfgs = [json.loads((REPO_ROOT / "experiments/configs" / c).read_text()) for c in
            ("audit_identity.json", "audit_identity_phase2.json", "audit_identity_phase3.json", "audit_identity_phase3b.json")]
    assert {c["max_identity_macro_f1"] for c in cfgs} == {0.7}
    assert all(c["identity_views"] == cfgs[0]["identity_views"] for c in cfgs)
