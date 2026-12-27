import json
import os
import sys
import joblib
import numpy as np
import pytest
import xgboost as xgb
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder

ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent import guardrails
from common import storage
from detect import gatekeeper, replay
from eval import bench
from prevent import policy
from src import distill
from tools import execute
from ui import dashboard


def test_sera_admission_and_l4_protocol_gate():
    ok, sc = guardrails.admit(
        {"faithful": 1.0, "override": "SAFE_UNBLOCK", "harm_blocked": False, "corrected_attack": "Benign", "steps": 2},
        {"protocol": "TCP", "reason": "SYN"}
    )
    assert ok is True and sc >= 0.75

    bad_harm, _ = guardrails.admit(
        {"faithful": 1.0, "override": "ESCALATE_HUMAN", "harm_blocked": True, "corrected_attack": "SYN", "steps": 2},
        {"protocol": "TCP", "reason": "SYN"}
    )
    assert bad_harm is False

    bad_proto, _ = guardrails.admit(
        {"faithful": 1.0, "override": "NONE", "harm_blocked": False, "corrected_attack": "SYN", "steps": 2},
        {"protocol": "UDP", "reason": "NTP"}
    )
    assert bad_proto is False

    # Holmes L4 gate blocks correcting UDP alert to SYN
    v = guardrails.verify(
        {"protocol": "UDP", "reason": "NTP", "pps": 2000.0},
        {"decision": "KEEP_BLOCK", "classification": "MISCLASSIFIED_ATTACK", "corrected_attack": "SYN", "key_evidence": ["NTP"]},
        pack="NTP",
        track=False
    )
    assert v["corrected_attack"] == "NTP"
    assert "L4 protocol invariant" in v["guard_note"]


def test_gatekeeper_shap_and_flow_id():
    xgb_model, iso_model, enc, stats = gatekeeper.load_models()
    vec = np.zeros((1, 26), dtype=np.float32)
    vec[0, 1] = 2.0
    vec[0, 5] = 6.0
    vec[0, 6] = 6.0
    vec[0, 7] = 6.0
    vec[0, 10] = 12000000.0
    vec[0, 11] = 2000000.0
    vec[0, 16] = 1.0
    vec[0, 21] = 5840.0
    vec[0, 25] = 80.0

    res = gatekeeper.score(vec, xgb_model, iso_model, enc, stats=stats)
    assert len(res["shap"]) == 5
    fid1 = gatekeeper.flow_id("10.0.0.1", "10.0.0.2", 12345, 80, 6)
    fid2 = gatekeeper.flow_id("10.0.0.2", "10.0.0.1", 80, 12345, 6)
    assert fid1.startswith("1:") and fid1 == fid2


def test_distill_incremental_and_rollback(tmp_path):
    rng = np.random.RandomState(42)
    classes = ["Benign", "SYN", "NTP", "PortMap"]
    enc = LabelEncoder().fit(classes)

    # Create separable 4-class synthetic data (26 features)
    xs, ys = [], []
    for idx, cls in enumerate(classes):
        blk = rng.normal(loc=idx * 5.0, scale=0.6, size=(80, 26)).astype(np.float32)
        xs.append(blk)
        ys.append(np.full(80, enc.transform([cls])[0], dtype=np.int32))
    x_all = np.vstack(xs)
    y_all = np.concatenate(ys)

    dtr = xgb.DMatrix(x_all, label=y_all, feature_names=gatekeeper.FEATURES)
    bst = xgb.train(
        {"objective": "multi:softprob", "num_class": 4, "max_depth": 4, "learning_rate": 0.2, "seed": 42},
        dtr,
        num_boost_round=15
    )
    ben_id = int(enc.transform(["Benign"])[0])
    iso = IsolationForest(n_estimators=25, random_state=42).fit(x_all[y_all == ben_id])
    iso.offset_ = -0.5

    xgb_p = str(tmp_path / "xgb.pkl")
    iso_p = str(tmp_path / "iso.pkl")
    lbl_p = str(tmp_path / "lbl.pkl")
    anc_p = str(tmp_path / "anc.npz")
    db_p = str(tmp_path / "dist.db")

    joblib.dump(bst, xgb_p)
    joblib.dump(iso, iso_p)
    joblib.dump(enc, lbl_p)
    distill.save_anchor(x_all, y_all, path=anc_p, per_class=60)
    storage.init(db_p)

    # 1. Clean verified samples -> accepted & atomically swapped
    for _ in range(15):
        vec = rng.normal(loc=0.0, scale=0.5, size=26).tolist()
        storage.remember("Benign", vec, conf=0.95, faithful=1.0, path=db_p)
    for _ in range(15):
        vec = rng.normal(loc=15.0, scale=0.5, size=26).tolist()
        storage.remember("PortMap", vec, conf=0.95, faithful=1.0, path=db_p)

    cfg = {"distillation": {"min_samples": 20, "boost_rounds": 8, "pseudo_weight": 0.7, "min_delta_f1": -0.01}}
    res_ok = distill.run(db_path=db_p, anchor_path=anc_p, xgb_path=xgb_p, iso_path=iso_p, labels_path=lbl_p, cfg=cfg)
    assert res_ok["status"] == "updated"
    assert res_ok["iso_updated"] is True
    assert storage.samples(unused=True, path=db_p) == []

    # 2. Poisoned labels (all anchor clusters flipped wrongly) -> rollback
    for cls_i in range(4):
        wrong_lbl = classes[(cls_i + 1) % 4]
        for _ in range(30):
            vec = rng.normal(loc=cls_i * 5.0, scale=0.3, size=26).tolist()
            storage.remember(wrong_lbl, vec, conf=0.9, faithful=1.0, path=db_p)

    cfg_bad = {"distillation": {"min_samples": 20, "boost_rounds": 25, "pseudo_weight": 5.0, "min_delta_f1": -0.005}}
    res_rb = distill.run(db_path=db_p, anchor_path=anc_p, xgb_path=xgb_p, iso_path=iso_p, labels_path=lbl_p, cfg=cfg_bad)
    assert res_rb["status"] == "rollback"
    assert res_rb["delta_f1"] < -0.005
    assert storage.metrics(path=db_p)["distill_rollbacks"] == 1.0


def test_policy_validator_and_xdp_c(tmp_path, monkeypatch):
    # Wildcard, self-lockout, malformed, and evidence-mismatch rules must be rejected
    bad_cases = [
        ({"proto": "UDP"}, None),
        ({"proto": "ANY", "dport": 80}, None),
        ({"proto": "TCP", "dport": 22}, None),
        ({"proto": "TCP", "dport": 8080}, None),
        ({"proto": "UDP", "dport": 53}, None),
        ({"proto": "UDP", "dport": 123, "tcp_mask": 2, "tcp_val": 2}, None),
        ({"proto": "ICMP", "dport": 80}, None),
        ({"proto": "TCP", "dport": 80, "len_min": 500, "len_max": 100}, None),
        ({"proto": "TCP", "dport": 443}, {"protocol": "UDP", "dst_port": 123}),
    ]
    for rule, ev in bad_cases:
        res = policy.validate(rule, evidence=ev)
        assert res["ok"] is False
        assert res["latency_ms"] < 5.0

    # Valid NTP amplification rule
    good = policy.validate({"proto": "UDP", "sport": 123, "len_min": 440}, evidence={"protocol": "UDP", "dst_port": 123})
    assert good["ok"] is True
    assert good["latency_ms"] < 5.0
    assert policy.match(good["rule"], {"proto": "UDP", "sport": 123, "dport": 54000, "length": 468}) is True
    assert policy.match(good["rule"], {"proto": "UDP", "sport": 123, "dport": 54000, "length": 48}) is False

    # IPC execute_rule works
    db = str(tmp_path / "rule.db")
    monkeypatch.setattr(execute, "enqueue", lambda k, i="", p=None: storage.enqueue(k, i, p, path=db))
    execute.set_enforcer(None)
    out = json.loads(execute.execute_rule({"proto": "UDP", "sport": 123, "len_min": 440}))
    assert out["status"] == "ok" and out["mode"] == "ipc"

    # Static check on prevent/xdp.c
    src = open(os.path.join(ROOT, "prevent", "xdp.c"), "r", encoding="utf-8").read()
    for token in ("ETH_P_8021Q_H", "stats_map", "rule_map", "rate_map", "bpf_ktime_get_ns", "BPF_PERCPU_ARRAY", "#pragma unroll"):
        assert token in src


def test_behavioral_clustering_and_token_bucket():
    rng = np.random.RandomState(42)
    keys = set()
    for _ in range(500):
        keys.add(dashboard.sig_key({
            "protocol": "TCP",
            "dst_port": int(rng.randint(49152, 65000)),
            "avg_packet_size": float(rng.randint(52, 118)),
            "pps": float(rng.randint(2100, 4500)),
            "syn_count": 40,
            "ack_count": 0,
            "rst_count": 0,
            "bwd_pkts": 0,
            "reason": "SYN"
        }))
    assert len(keys) == 1

    b = dashboard.Bucket(rate_min=5)
    hits = [b.allow(now=100.0) for _ in range(8)]
    assert sum(hits) == 5
    # After 12s, 1 token refills (5 tokens / 60s = 1 token / 12s)
    assert b.allow(now=112.0) is True
    assert b.allow(now=112.0) is False


def test_mock_xdp_and_offline_replay(tmp_path):
    xdp = replay.MockXDP(ttl=60)
    xdp.allow("10.0.0.0/24")
    xdp.block("198.51.100.5", ttl=60, now=100.0)
    xdp.add_rule({"proto": "UDP", "sport": 123, "len_min": 440})

    assert xdp.inspect({"src_ip": "10.0.0.9", "proto": "UDP", "sport": 123, "length": 500}, now=110.0) == "PASS"
    assert xdp.inspect({"src_ip": "198.51.100.5", "proto": "TCP", "dport": 80, "length": 60}, now=110.0) == "DROP_IP"
    assert xdp.inspect({"src_ip": "198.51.100.5", "proto": "TCP", "dport": 80, "length": 60}, now=170.0) == "PASS"
    assert xdp.inspect({"src_ip": "203.0.113.9", "proto": "UDP", "sport": 123, "length": 468}, now=110.0) == "DROP_RULE"

    syn_csv = os.path.join(ROOT, "data", "raw", "CIC-DDoS2019", "test", "Syn.csv")
    if os.path.exists(syn_csv):
        db = str(tmp_path / "replay.db")
        log = str(tmp_path / "replay.log")
        summary = replay.replay(syn_csv, limit=30, db_path=db, log_path=log, mock_xdp=True)
        assert summary["total"] == 30
        assert summary["alerts"] + summary["benign"] + summary["xdp_dropped"] == 30
        assert storage.metrics(path=db)["xdp_pass_pkts"] >= 1.0


def test_eval_stats_helpers():
    # IEEE 12/2026 discordant pairs (2 vs 16) -> exact McNemar p = 0.001312
    assert bench.mcnemar(2, 16) == pytest.approx(0.001312, abs=1e-5)
    lo, hi = bench.wilson(16, 80)
    assert 0.12 <= lo <= 0.135 and 0.29 <= hi <= 0.31

    # Verify _metrics uses only present test classes for Macro-F1
    yt = np.array([0, 0, 1, 1, 2, 2])
    yp = np.array([0, 0, 1, 1, 2, 2])
    m = bench._metrics(yt, yp, benign_id=0)
    assert m["acc"] == 1.0 and m["macro_f1"] == 1.0 and m["mcc"] == 1.0 and m["fpr"] == 0.0


def test_leakage_free_parser_split_and_trainer_weights(tmp_path):
    import pandas as pd
    from src import parser, trainer

    # Create imbalanced synthetic dataset (100 Benign, 100 SYN, 10 Web_Attack)
    rows = []
    for lbl, n in (("Benign", 100), ("SYN", 100), ("Web_Attack", 10)):
        for i in range(n):
            r = {c: float(i + 1) for c in parser.FEATURES}
            r["Label"] = lbl
            rows.append(r)

    raw_csv = str(tmp_path / "dataset.csv")
    pd.DataFrame(rows).to_csv(raw_csv, index=False)

    out_dir = str(tmp_path / "div")
    le_p = str(tmp_path / "labels.pkl")
    st_p = str(tmp_path / "stats.pkl")

    tr_p, va_p, te_p = parser.split(raw_csv, out_dir=out_dir, le_path=le_p)
    tr = pd.read_csv(tr_p)
    va = pd.read_csv(va_p)
    te = pd.read_csv(te_p)

    # All 3 classes including minority Web_Attack must appear in train, val, and test
    assert set(tr["Label"]) == {0, 1, 2}
    assert set(va["Label"]) == {0, 1, 2}
    assert set(te["Label"]) == {0, 1, 2}
    assert len(tr) + len(va) + len(te) == 210

    # Train-only stats computation works without reading val/test
    st = parser.compute(tr_p, out_path=st_p)
    assert len(st) == 26 and st["Flow Duration"]["std"] > 0

    # Sample weights upweight minority class without exceeding cap
    w = trainer.weights(tr["Label"].to_numpy(dtype=np.int32), num_class=3)
    assert w.max() > w.min() and w.max() <= 10.0
