import json
import os
import sys

ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from common.storage import DB_PATH, by_ip, connect


def read_alert(src_ip="", max_lines=20):
    try:
        items = by_ip(ip=src_ip, limit=max_lines)
        return json.dumps({
            "status": "ok" if items else "empty",
            "count": len(items),
            "alerts": items
        })
    except Exception as err:
        return json.dumps({"status": "error", "message": str(err)})


def read_flow(src_ip):
    items = by_ip(ip=src_ip, limit=5)
    if not items:
        return json.dumps({"status": "not_found", "src_ip": src_ip})

    last = items[-1]
    pps = float(last.get("pps", 0.0) or 0.0)
    sz = float(last.get("avg_packet_size", 0.0) or 0.0)
    dur_ms = float(last.get("flow_duration_ms", 0.0) or 0.0)
    dur = max(dur_ms / 1000.0, 0.001)
    fwd = int(last.get("fwd_pkts", 0) or 0)
    bwd = int(last.get("bwd_pkts", 0) or 0)
    bytes_s = float(last.get("flow_bytes_s", 0.0) or 0.0)
    total_pkts = fwd + bwd if (fwd or bwd) else int(pps * dur)
    total_bytes = int(bytes_s * dur) if bytes_s else int(total_pkts * sz)

    return json.dumps({
        "src_ip": last.get("src_ip"),
        "protocol": last.get("protocol"),
        "dst_port": last.get("dst_port"),
        "pps": pps,
        "avg_packet_size_bytes": sz,
        "duration_secs": round(dur, 3),
        "flow_duration_ms": round(dur_ms, 2),
        "flow_bytes_s": bytes_s,
        "fwd_pkts": fwd,
        "bwd_pkts": bwd,
        "syn_count": int(last.get("syn_count", 0) or 0),
        "ack_count": int(last.get("ack_count", 0) or 0),
        "rst_count": int(last.get("rst_count", 0) or 0),
        "total_packets": total_pkts,
        "total_bytes": total_bytes,
        "ttl_secs": last.get("ttl_secs"),
        "reason": last.get("reason"),
        "offense_count": last.get("offense_count"),
        "ml_conf": last.get("ml_conf"),
        "band": last.get("band"),
        "recent_reasons": sorted({r.get("reason") for r in items if r.get("reason")})
    })


def read_metrics():
    conn = connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*), COUNT(DISTINCT src_ip) FROM alerts;")
        row = cur.fetchone() or (0, 0)
        cur.execute("SELECT reason, COUNT(*) FROM alerts GROUP BY reason;")
        dist = {r[0]: r[1] for r in cur.fetchall() if r[0]}
        return json.dumps({
            "total_alerts": row[0] or 0,
            "blocked_ips": row[1] or 0,
            "distribution": dist
        })
    finally:
        conn.close()
