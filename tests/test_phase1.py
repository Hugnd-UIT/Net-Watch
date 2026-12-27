import json
import os
import sqlite3
import sys
import time
import joblib
import pytest
from cachetools import TTLCache

ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from common import config, storage
from tools import execute, rag
from agent.engine import Engine
from ui import dashboard


def test_config_loads(tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("llm:\n  timeout: 45\nclustering:\n  size_bucket: 50\n", encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text("LLM_URL=https://api.xkiro.com/v1\nLLM_MODEL=mistralai/mistral-large-2512\nNETWORK_INTERFACE=ens33\n", encoding="utf-8")

    for k in ("LLM_URL", "LLM_MODEL", "LLM_API_KEY", "NETWORK_INTERFACE"):
        monkeypatch.delenv(k, raising=False)

    cfg = config.load(path=str(cfg_file), env=str(env_file))
    assert cfg["llm"]["url"] == "https://api.xkiro.com/v1"
    assert cfg["llm"]["model"] == "mistralai/mistral-large-2512"
    assert cfg["llm"]["timeout"] == 45
    assert cfg["detection"]["interface"] == "ens33"
    assert cfg["security"]["allow_command"] is False


def test_storage_migration_stats_ipc_and_samples(tmp_path):
    db = str(tmp_path / "alerts.db")
    log = str(tmp_path / "alerts.log")

    # Simulate legacy pre-Phase-1 schema
    conn = sqlite3.connect(db)
    conn.execute(
        """
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL,
            src_ip TEXT,
            protocol TEXT,
            dst_port INTEGER,
            reason TEXT,
            pps REAL,
            ttl_secs INTEGER,
            offense_count INTEGER,
            avg_packet_size REAL,
            fwd_pkts INTEGER,
            bwd_pkts INTEGER,
            syn_count INTEGER,
            ack_count INTEGER,
            rst_count INTEGER,
            flow_duration_ms REAL,
            flow_bytes_s REAL,
            audit_decision TEXT,
            audit_classification TEXT,
            audit_corrected_attack TEXT,
            audit_reason TEXT,
            audit_steps INTEGER,
            audit_history TEXT,
            audit_payload TEXT,
            unbanned_processed INTEGER DEFAULT 0
        );
        """
    )
    conn.commit()
    conn.close()

    # init() must migrate cleanly without error
    storage.init(db)

    now = time.time()
    storage.record(
        {
            "timestamp": now,
            "src_ip": "10.0.0.5",
            "protocol": "TCP",
            "dst_port": 80,
            "reason": "SYN",
            "pps": 2500.0,
            "ml_conf": 0.91,
            "ml_entropy": 0.28,
            "top_preds": [["SYN", 0.91], ["DDoS", 0.06]],
            "iso_score": -0.62,
            "z_scores": {"SYN Flag Count": 4.2},
            "band": "LOW_CONF"
        },
        path=db,
        log=log
    )

    assert storage.audited("10.0.0.5", now, path=db) is False
    rows = storage.alerts(limit=10, pending=True, path=db)
    assert len(rows) == 1
    assert rows[0]["ml_conf"] == pytest.approx(0.91)
    assert rows[0]["top_preds"][0][0] == "SYN"

    storage.audit(
        "10.0.0.5",
        now,
        {
            "decision": "KEEP_BLOCK",
            "classification": "TRUE_POSITIVE",
            "corrected_attack": "SYN",
            "reason": "Confirmed SYN flood",
            "steps": 2,
            "override": "NONE",
            "faithful": 1.0
        },
        path=db
    )
    assert storage.audited("10.0.0.5", now, path=db) is True

    # Real stats
    storage.bump("benign_flows", 12, path=db)
    storage.metric("xdp_drop_pkts", 5000, path=db)
    stats = storage.metrics(path=db)
    assert stats["benign_flows"] == 12.0
    assert stats["xdp_drop_pkts"] == 5000.0

    # IPC queue
    aid = storage.enqueue("extend", "10.0.0.5", {"ttl": 7200}, path=db)
    acts = storage.pending(path=db)
    assert len(acts) == 1
    assert acts[0]["id"] == aid
    assert acts[0]["kind"] == "extend"
    assert acts[0]["payload"]["ttl"] == 7200
    storage.complete(aid, path=db)
    assert storage.pending(path=db) == []

    # Verified samples buffer (Gap 2)
    sid = storage.remember("SYN", [1.0] * 26, conf=0.95, faithful=1.0, path=db)
    buf = storage.samples(unused=True, path=db)
    assert len(buf) == 1 and buf[0]["id"] == sid
    storage.mark([sid], path=db)
    assert storage.samples(unused=True, path=db) == []


def test_execute_ipc_and_security_gate(tmp_path, monkeypatch):
    db = str(tmp_path / "ipc.db")
    monkeypatch.setattr(storage, "DB_PATH", db)
    monkeypatch.setattr(execute, "enqueue", lambda k, i="", p=None: storage.enqueue(k, i, p, path=db))
    execute.set_enforcer(None)

    res1 = json.loads(execute.execute_unban("192.0.2.10"))
    res2 = json.loads(execute.execute_extend("192.0.2.20", 7200))
    assert res1["status"] == "ok" and res1["mode"] == "ipc"
    assert res2["status"] == "ok" and res2["mode"] == "ipc"

    acts = storage.pending(path=db)
    assert [(a["kind"], a["ip"]) for a in acts] == [("unban", "192.0.2.10"), ("extend", "192.0.2.20")]

    # Shell command execution must be disabled by default
    cmd_res = json.loads(execute.execute_command("iptables -L"))
    assert cmd_res["status"] == "disabled"


def test_rag_covers_all_18_model_labels_and_bm25():
    labels_path = os.path.join(ROOT, "models", "labels.pkl")
    le = joblib.load(labels_path)
    for cls in le.classes_:
        entry = json.loads(rag.lookup_mechanism(str(cls)))
        assert entry["label"] != "Zero-Day", f"Missing RAG entry for trained label: {cls}"

    # Port lookup & BM25 semantic search
    assert json.loads(rag.lookup_mechanism("123"))["label"] == "NTP"
    assert json.loads(rag.lookup_mechanism("111"))["label"] == "PortMap"
    assert json.loads(rag.lookup_mechanism("monlist reflection amplification"))["label"] == "NTP"
    assert json.loads(rag.lookup_mechanism("ssh credential stuffing"))["label"] == "Brute_Force"
    assert json.loads(rag.lookup_mechanism("sql injection web payload"))["label"] == "Web_Attack"


def test_dashboard_ttlcache_and_honest_metrics(tmp_path, monkeypatch):
    db = str(tmp_path / "dash.db")
    log = str(tmp_path / "dash.log")
    monkeypatch.setattr(storage, "DB_PATH", db)
    monkeypatch.setattr(storage, "LOG_PATH", log)
    monkeypatch.setattr(dashboard, "DB_PATH", db)
    monkeypatch.setattr(dashboard, "db_alerts", lambda limit=50, pending=False: storage.alerts(limit=limit, pending=pending, path=db))
    monkeypatch.setattr(dashboard, "db_audit", lambda ip, ts, data: storage.audit(ip, ts, data, path=db))
    monkeypatch.setattr(dashboard, "db_audited", lambda ip, ts: storage.audited(ip, ts, path=db))
    monkeypatch.setattr(dashboard, "db_metrics", lambda: storage.metrics(path=db))

    assert isinstance(dashboard.AUDIT_KEYS, TTLCache)
    assert isinstance(dashboard.AUDIT_CACHE, TTLCache)
    assert isinstance(dashboard.SIG_CACHE, TTLCache)

    now = time.time()
    storage.record(
        {
            "timestamp": now,
            "src_ip": "198.51.100.7",
            "protocol": "UDP",
            "dst_port": 123,
            "reason": "NTP",
            "pps": 900.0,
            "avg_packet_size": 468.0
        },
        path=db,
        log=log
    )
    storage.bump("benign_flows", 42, path=db)

    # Must not crash with AttributeError on TTLCache.add
    dashboard.update_alerts("198.51.100.7", now, {"decision": "KEEP_BLOCK", "classification": "TRUE_POSITIVE", "reason": "NTP flood"})
    rows = dashboard.get_alerts(limit=10)
    assert len(rows) == 1
    assert rows[0]["audit"]["decision"] == "KEEP_BLOCK"

    # Signature key uses behavioral coarse clustering
    assert dashboard.sig_key(rows[0]) == "UDP:123:SMALL:HIGH:L4:NTP"

    # Real system stats returned, no fabricated TN formula in HTML
    m = dashboard.get_metrics()
    assert m["system"]["benign_flows"] == 42.0
    assert "filtered.length * 5 + 320" not in dashboard.HTML_TEMPLATE


def test_engine_cloud_api_and_no_shell_tool(tmp_path, monkeypatch):
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(
        "llm:\n  url: https://api.xkiro.com/v1\n  model: mistralai/mistral-large-2512\n  api_key: test-key\n",
        encoding="utf-8"
    )
    import agent.engine as eng_mod
    monkeypatch.setattr(eng_mod, "ENV_PATH", str(tmp_path / "no.env"))
    for k in ("LLM_URL", "LLM_MODEL", "LLM_API_KEY"):
        monkeypatch.delenv(k, raising=False)

    eng = Engine(config_file=str(cfg_file))
    assert eng.url == "https://api.xkiro.com/v1/chat/completions"
    assert eng.api_key == "test-key"
    assert "execute_command" not in eng.tools

    # Missing API key must raise RuntimeError
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("llm:\n  url: https://api.xkiro.com/v1\n  model: mistralai/mistral-large-2512\n", encoding="utf-8")
    with pytest.raises(RuntimeError):
        Engine(config_file=str(bad_cfg))
