"""Identity-feature guard (ADR-009 item 2, Decision 3.3).

A model's feature matrix is built only from schema fields with role "feature"
(models/common/data.py). This module names what must never reach it and which
role-"feature" columns still carry identity-like information.
"""
import json

from models.common.config import REPO_ROOT

IDENTITY_ROLES = ("identifier", "time")
# Never model inputs, whatever role a future schema gives them: addresses, ports, ids, clocks, labels.
FORBIDDEN = {"ip_a", "ip_b", "port_a", "port_b", "flow_id", "start_ts", "end_ts", "exp_id", "device_id",
             "mac", "mac_a", "mac_b", "src_mac", "dst_mac", "label", "attack_family"}

# Role "feature" and kept as inputs, but they encode protocol / service identity rather than
# behaviour: the shortcut audit (models/audit/dae_shortcut_audit.py) removes them as a group.
CATEGORICAL_IDENTITY_RISK = {
    "proto": "IP protocol number (TCP/UDP/ARP): with one protocol per device role it names the device class",
    "dst_port_category": "service port class: with one service per device it names the device and its peer",
}


def load_schema(version="0.1.0"):
    return json.loads((REPO_ROOT / f"feature-extractor/schema/flow_schema_v{version}.json").read_text())


def identity_fields(schema):
    return {f["name"] for f in schema["fields"] if f["role"] in IDENTITY_ROLES}


def violations(features, schema):
    """Features that are identity or time fields, forbidden names, or look like a MAC/IP column."""
    bad = identity_fields(schema) | FORBIDDEN
    return [f for f in features if f in bad or "mac" in f.lower() or f.lower().startswith("ip_")]


def check_features(features, schema):
    v = violations(features, schema)
    if v:
        raise ValueError(f"identity fields in the feature matrix (ADR-009): {v}")
    return list(features)
