import os
import re
import sys

ROOT_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from common.config import load
from common.storage import bump

UDP_ONLY = {"NTP", "SSDP", "SNMP", "TFTP", "PORTMAP", "UDP", "UDP-LAG"}
TCP_ONLY = {"SYN", "BRUTE_FORCE", "BRUTE FORCE", "WEB_ATTACK", "WEB ATTACK", "HTTP"}


def proto_ok(proto, label):
    p = str(proto or "").upper()
    l = str(label or "").strip().upper()
    if not p or not l or l in ("BENIGN", "NONE", "ZERO-DAY", "DDOS", "BOTNET", "PORTSCAN", "PORT SCAN"):
        return True
    if p == "UDP" and l in TCP_ONLY:
        return False
    if p == "TCP" and l in UDP_ONLY:
        return False
    return True


def admit(verdict, alert, tau=0.5, threshold=0.75):
    if verdict.get("harm_blocked") or verdict.get("override") == "ESCALATE_HUMAN":
        return False, 0.0

    faith = float(verdict.get("faithful", 0.0) or 0.0)
    inv = 1.0
    label = verdict.get("corrected_attack") or alert.get("reason", "")
    pok = 1.0 if proto_ok(alert.get("protocol", ""), label) else 0.0
    steps = int(verdict.get("steps", 0) or 0)
    corrob = 1.0 if steps >= 2 else 0.6

    sigs = [faith, inv, pok, corrob]
    mean_s = sum(sigs) / len(sigs)
    agree = sum(1 for s in sigs if s >= tau) / len(sigs)
    score = round(mean_s * agree, 4)
    return bool(score >= threshold), score


def route(alert, cfg=None):
    det = (cfg or load()).get("detection", {})
    reason = str(alert.get("reason", "") or "").strip()
    if reason.lower() in ("zero-day", "zeroday", "unknown"):
        return "ZERO_DAY"

    high = float(det.get("high_conf", 0.95))
    max_ent = float(det.get("high_entropy", 0.35))
    conf = alert.get("ml_conf")
    ent = alert.get("ml_entropy")

    if conf is not None and float(conf) > 0.0:
        cval = float(conf)
        eval_ = float(ent) if ent is not None else 0.0
        if cval >= high and eval_ <= max_ent:
            return "HIGH_CONF"

    return "LOW_CONF"


def _norm(text):
    return re.sub(r"\s+", " ", str(text or "").strip()).lower()


def faithful(evidence, pack):
    if not evidence or not isinstance(evidence, list):
        return 0.0

    hay = _norm(pack)
    if not hay:
        return 0.0

    items = [str(x).strip() for x in evidence if str(x).strip()]
    if not items:
        return 0.0

    hits = 0
    for item in items:
        needle = _norm(item)
        if needle and needle in hay:
            hits += 1
            continue

        # Allow exact numeric value match if LLM formats "key=val" vs "key: val"
        compact_n = re.sub(r"[\s:=]+", "", needle)
        compact_h = re.sub(r"[\s:=]+", "", hay)
        if len(compact_n) >= 4 and compact_n in compact_h:
            hits += 1

    return round(hits / len(items), 4)


def verify(alert, verdict, pack="", subnet=None, cfg=None, track=True):
    det = (cfg or load()).get("detection", {})
    out = dict(verdict or {})
    decision = str(out.get("decision", "KEEP_BLOCK") or "KEEP_BLOCK").upper()
    band = alert.get("band") or route(alert, cfg)
    quotes = out.get("key_evidence") or []
    score = faithful(quotes, pack) if pack else (1.0 if quotes else 0.0)

    out["band"] = band
    out["faithful"] = score

    if decision != "UNBLOCK":
        out["override"] = "NONE"
        corr = out.get("corrected_attack", "")
        proto = str(alert.get("protocol", "") or "").upper()
        if corr and not proto_ok(proto, corr):
            out["corrected_attack"] = str(alert.get("reason", "SYN") or "SYN")
            out["guard_note"] = f"L4 protocol invariant blocked {corr} on {proto}"
        else:
            out["guard_note"] = "OK" if (not pack or score >= 0.5) else "Low evidence grounding"
        out["harm_blocked"] = False
        return out

    blocks = []

    # 1. Confidence Band Lock (IEEE 12/2026: block override on high-conf ML)
    if band == "HIGH_CONF":
        blocks.append("High-confidence ML lock (band=HIGH_CONF)")

    # 2. Telemetry & Flood Invariants
    proto = str(alert.get("protocol", "") or "").upper()
    pps = float(alert.get("pps", 0.0) or 0.0)
    fwd = int(alert.get("fwd_pkts", 0) or 0)
    bwd = int(alert.get("bwd_pkts", 0) or 0)
    syn = int(alert.get("syn_count", 0) or 0)
    ack = int(alert.get("ack_count", 0) or 0)
    rst = int(alert.get("rst_count", 0) or 0)

    flood_syn = int(det.get("flood_syn", 10))
    flood_rst = int(det.get("flood_rst", 20))
    flood_pps = float(det.get("flood_pps", 1500.0))

    if proto == "TCP" and (fwd > 0 or syn > 0) and bwd == 0 and ack == 0:
        blocks.append("Unidirectional TCP flow without handshake (bwd=0, ack=0)")
    elif proto != "TCP" and fwd >= 20 and bwd == 0 and pps >= 100.0:
        blocks.append("Unidirectional high-rate flow (bwd=0)")

    if pps >= flood_pps:
        blocks.append(f"Volumetric flood PPS ({pps:.1f} >= {flood_pps:.1f})")
    if syn > flood_syn and ack == 0:
        blocks.append(f"SYN flood invariant (syn={syn}, ack=0)")
    if rst > flood_rst:
        blocks.append(f"RST flood invariant (rst={rst} > {flood_rst})")

    # 3. Distributed Botnet Invariant
    if isinstance(subnet, dict) and subnet.get("is_distributed_cluster"):
        blocks.append("Active /24 botnet cluster detected")

    # 4. Quote Faithfulness Invariant
    if pack and score < 0.5:
        blocks.append(f"Unfaithful evidence quotes (score={score:.2f})")

    if blocks:
        note = "; ".join(blocks)
        out["decision"] = "KEEP_BLOCK"
        out["classification"] = "TRUE_POSITIVE"
        out["corrected_attack"] = str(alert.get("reason", "SYN") or "SYN")
        out["override"] = "ESCALATE_HUMAN"
        out["guard_note"] = note
        out["harm_blocked"] = True
        out["reason"] = f"[Guard Blocked UNBLOCK: {note}] {out.get('reason', '')}".strip()

        if track:
            try:
                bump("harms_blocked", 1.0)
            except Exception:
                pass
        return out

    out["override"] = "SAFE_UNBLOCK"
    out["guard_note"] = "Passed all invariants"
    out["harm_blocked"] = False
    return out
