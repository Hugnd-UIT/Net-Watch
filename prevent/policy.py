import json
import re
import time

MAX_RULES = 32
PROTECTED_DPORTS = {22, 8080}

PROTO_MAP = {
    "ICMP": 1,
    "TCP": 6,
    "UDP": 17,
    1: 1,
    6: 6,
    17: 17
}


def _proto(val):
    if isinstance(val, int):
        return PROTO_MAP.get(val, 0)
    text = str(val or "").strip().upper()
    if text.isdigit():
        return PROTO_MAP.get(int(text), 0)
    return PROTO_MAP.get(text, 0)


def parse(text):
    raw = str(text or "").strip()
    if not raw:
        return None
    fenced = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", raw, flags=re.IGNORECASE)
    cand = fenced.group(1) if fenced else None
    if not cand:
        brace = re.search(r"(\{[\s\S]*\})", raw)
        if brace:
            cand = brace.group(1)
    if not cand:
        return None
    try:
        obj = json.loads(cand)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def validate(rule, evidence=None):
    t0 = time.perf_counter()

    def fail(msg):
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return {"ok": False, "reason": msg, "rule": None, "latency_ms": ms}

    if not isinstance(rule, dict):
        return fail("Rule must be a JSON object")

    proto = _proto(rule.get("proto"))
    if proto not in (1, 6, 17):
        return fail("Invalid or wildcard protocol (must be TCP, UDP, or ICMP)")

    try:
        sport = int(rule.get("sport", 0) or 0)
        dport = int(rule.get("dport", 0) or 0)
        tcp_mask = int(rule.get("tcp_mask", 0) or 0)
        tcp_val = int(rule.get("tcp_val", 0) or 0)
        len_min = int(rule.get("len_min", 0) or 0)
        len_max = int(rule.get("len_max", 0) or 0)
    except Exception:
        return fail("Non-integer rule field")

    if not (0 <= sport <= 65535 and 0 <= dport <= 65535):
        return fail("Port out of valid range 0..65535")

    if not (0 <= len_min <= 65535 and 0 <= len_max <= 65535):
        return fail("Packet length out of valid range 0..65535")

    if len_max > 0 and len_min > len_max:
        return fail("len_min cannot exceed len_max")

    if not (0 <= tcp_mask <= 0x3F and 0 <= tcp_val <= 0x3F):
        return fail("TCP flag mask/value out of valid 6-bit range 0..63")

    if (tcp_val & ~tcp_mask) != 0:
        return fail("tcp_val has bits outside tcp_mask")

    if proto != 6 and (tcp_mask != 0 or tcp_val != 0):
        return fail("TCP flags are only valid for TCP protocol")

    if proto == 1 and (sport != 0 or dport != 0):
        return fail("Ports are invalid for ICMP protocol")

    # Anti-wildcard: require at least one specific selector beyond protocol
    specific = any((sport > 0, dport > 0, tcp_mask > 0, len_min > 0, len_max > 0))
    if not specific:
        return fail("Overbroad wildcard rule rejected (blocks entire protocol)")

    # Anti-self-lockout: protect admin SSH / dashboard ports
    if dport in PROTECTED_DPORTS:
        return fail(f"Protected management destination port {dport} cannot be blocked")

    # Protect normal outbound DNS unless constrained to amplification payload size
    if dport == 53 and proto == 17 and len_min < 256 and sport == 0:
        return fail("Unconstrained UDP dport 53 block risks DNS self-outage (set len_min>=256 or sport)")

    # Evidence consistency gate (anti-prompt-injection pivot)
    if isinstance(evidence, dict):
        ev_proto = _proto(evidence.get("protocol"))
        if ev_proto in (1, 6, 17) and ev_proto != proto:
            return fail(f"Rule protocol {proto} mismatches observed alert protocol {ev_proto}")

        ev_port = int(evidence.get("dst_port", 0) or 0)
        if ev_port > 0 and dport > 0 and dport != ev_port and sport != ev_port:
            return fail(f"Rule ports ({sport}/{dport}) mismatch observed port {ev_port}")

    clean = {
        "active": 1,
        "proto": proto,
        "sport": sport,
        "dport": dport,
        "tcp_mask": tcp_mask,
        "tcp_val": tcp_val,
        "len_min": len_min,
        "len_max": len_max
    }
    ms = round((time.perf_counter() - t0) * 1000.0, 4)
    return {"ok": True, "reason": "Valid XDP rule", "rule": clean, "latency_ms": ms}


def match(rule, pkt):
    if not rule or not rule.get("active", 1):
        return False
    proto = _proto(pkt.get("proto"))
    sport = int(pkt.get("sport", 0) or 0)
    dport = int(pkt.get("dport", 0) or 0)
    flags = int(pkt.get("tcp_flags", 0) or 0) & 0x3F
    plen = int(pkt.get("length", 0) or 0)

    if rule["proto"] != 0 and rule["proto"] != proto:
        return False
    if rule["sport"] != 0 and rule["sport"] != sport:
        return False
    if rule["dport"] != 0 and rule["dport"] != dport:
        return False
    if rule["tcp_mask"] != 0 and (flags & rule["tcp_mask"]) != rule["tcp_val"]:
        return False
    if rule["len_min"] != 0 and plen < rule["len_min"]:
        return False
    if rule["len_max"] != 0 and plen > rule["len_max"]:
        return False
    return True
