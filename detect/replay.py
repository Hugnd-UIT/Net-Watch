import argparse
import ipaddress
import os
import sys
import time
import numpy as np
import pandas as pd

ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from common.config import load
from common.storage import bump, metric, record
from detect.gatekeeper import FEATURES, load_models, score
from prevent.policy import MAX_RULES, match, validate


class MockXDP:

    def __init__(self, ttl=300):
        self.ttl = ttl
        self.whitelist = []
        self.blacklist = {}
        self.rules = {}
        self.passed = 0
        self.dropped = 0
        self.rule_drops = 0

    def allow(self, cidr):
        self.whitelist.append(ipaddress.IPv4Network(cidr, strict=False))

    def whitelisted(self, ip):
        try:
            addr = ipaddress.IPv4Address(ip)
            return any(addr in net for net in self.whitelist)
        except Exception:
            return False

    def blocked(self, ip, now=None):
        ts = time.time() if now is None else now
        exp = self.blacklist.get(ip)
        if exp is None:
            return False
        if exp <= ts:
            self.blacklist.pop(ip, None)
            return False
        return True

    def block(self, ip, ttl=None, now=None):
        ts = time.time() if now is None else now
        self.blacklist[ip] = ts + int(ttl or self.ttl)

    def unban(self, ip):
        self.blacklist.pop(ip, None)

    def add_rule(self, rule, evidence=None, slot=None):
        res = validate(rule, evidence=evidence)
        if not res["ok"]:
            return res
        if slot is None:
            for i in range(MAX_RULES):
                if i not in self.rules:
                    slot = i
                    break
        if slot is None:
            return {"ok": False, "reason": "No free slots", "rule": None}
        self.rules[int(slot)] = res["rule"]
        return {"ok": True, "slot": int(slot), "rule": res["rule"]}

    def inspect(self, pkt, now=None):
        ip = pkt.get("src_ip", "")
        if ip and self.whitelisted(ip):
            self.passed += 1
            return "PASS"
        if ip and self.blocked(ip, now=now):
            self.dropped += 1
            return "DROP_IP"
        for rule in self.rules.values():
            if match(rule, pkt):
                self.dropped += 1
                self.rule_drops += 1
                return "DROP_RULE"
        self.passed += 1
        return "PASS"


def _load(path, limit=500):
    if path.endswith(".parquet"):
        df = pd.read_parquet(path)
        if limit and len(df) > limit:
            df = df.head(limit)
    else:
        df = pd.read_csv(path, nrows=limit, low_memory=False, encoding_errors="replace")
    df.columns = df.columns.str.strip()
    return df


def _proto(row):
    raw = row.get("Protocol", 6)
    try:
        num = int(float(raw))
    except Exception:
        return "TCP"
    return {1: "ICMP", 6: "TCP", 17: "UDP"}.get(num, "TCP")


def replay(path, limit=500, db_path=None, log_path=None, mock_xdp=True):
    cfg = load()
    xgb_model, iso_model, enc, stats = load_models()
    xdp = MockXDP(ttl=int(cfg.get("enforcement", {}).get("ban_ttl", [300])[0])) if mock_xdp else None

    df = _load(path, limit=limit)
    for col in FEATURES:
        if col not in df.columns:
            df[col] = 0.0
        df[col] = pd.to_numeric(df[col], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)

    summary = {"total": 0, "xdp_dropped": 0, "benign": 0, "alerts": 0, "bands": {}}

    for idx, row in df.iterrows():
        summary["total"] += 1
        ip = str(row.get("Source IP", f"198.51.100.{(idx % 250) + 1}")).strip()
        proto = _proto(row)
        dport = int(float(row["Destination Port"]))
        sport = int(float(row.get("Source Port", 0) or 0))
        plen = int(float(row["Fwd Packet Length Mean"]))

        if xdp is not None:
            pkt = {
                "src_ip": ip,
                "proto": proto,
                "sport": sport,
                "dport": dport,
                "tcp_flags": 0x02 if float(row["SYN Flag Count"]) > 0 and float(row["ACK Flag Count"]) == 0 else 0x10,
                "length": plen
            }
            verdict = xdp.inspect(pkt)
            if verdict != "PASS":
                summary["xdp_dropped"] += 1
                continue

        vec = np.array([[float(row[c]) for c in FEATURES]], dtype=np.float32)
        res = score(vec, xgb_model, iso_model, enc, stats=stats, cfg=cfg)

        if not res["attack"]:
            summary["benign"] += 1
            if db_path:
                bump("benign_flows", 1.0, path=db_path)
            else:
                bump("benign_flows", 1.0)
            continue

        summary["alerts"] += 1
        band = res["band"]
        summary["bands"][band] = summary["bands"].get(band, 0) + 1

        if xdp is not None:
            xdp.block(ip)

        entry = {
            "timestamp": time.time(),
            "src_ip": ip,
            "protocol": proto,
            "dst_port": dport,
            "reason": res["reason"],
            "pps": float(row["Flow Packets/s"]),
            "ttl_secs": 300,
            "offense_count": 1,
            "avg_packet_size": round(float(row["Fwd Packet Length Mean"]), 2),
            "fwd_pkts": int(float(row["Total Fwd Packets"])),
            "bwd_pkts": int(float(row["Total Backward Packets"])),
            "syn_count": int(float(row["SYN Flag Count"])),
            "ack_count": int(float(row["ACK Flag Count"])),
            "rst_count": int(float(row["RST Flag Count"])),
            "flow_duration_ms": round(float(row["Flow Duration"]) / 1000.0, 3),
            "flow_bytes_s": round(float(row["Flow Bytes/s"]), 2),
            "ml_conf": res["ml_conf"],
            "ml_entropy": res["ml_entropy"],
            "top_preds": res["top_preds"],
            "iso_score": res["iso_score"],
            "z_scores": res["z_scores"],
            "band": band
        }
        if db_path:
            record(entry, path=db_path, log=log_path or (db_path + ".log"))
            bump("attack_flows", 1.0, path=db_path)
        else:
            record(entry)
            bump("attack_flows", 1.0)

    if xdp is not None:
        if db_path:
            metric("xdp_pass_pkts", float(xdp.passed), path=db_path)
            metric("xdp_drop_pkts", float(xdp.dropped), path=db_path)
            metric("xdp_rule_drops", float(xdp.rule_drops), path=db_path)
        else:
            metric("xdp_pass_pkts", float(xdp.passed))
            metric("xdp_drop_pkts", float(xdp.dropped))
            metric("xdp_rule_drops", float(xdp.rule_drops))

    return summary


def main():
    ap = argparse.ArgumentParser(description="Offline Replay Mode with Mock XDP")
    ap.add_argument("--replay", required=True, help="Path to CIC CSV or Parquet file")
    ap.add_argument("--limit", type=int, default=500, help="Maximum flows to replay")
    ap.add_argument("--mock-xdp", action="store_true", default=True, help="Enable in-RAM Mock XDP")
    args = ap.parse_args()

    out = replay(args.replay, limit=args.limit, mock_xdp=args.mock_xdp)
    print(f"[+] Replay complete: {out}")


if __name__ == "__main__":
    main()
