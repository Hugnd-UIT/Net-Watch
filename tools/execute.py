import os
import sys
import json
import time
import shlex
import subprocess

ROOT_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from common.config import load
from common.storage import enqueue
from prevent.policy import validate as validate_rule

ENFORCER_REF = None


def set_enforcer(enforcer):
    global ENFORCER_REF
    ENFORCER_REF = enforcer


def execute_unban(src_ip):
    global ENFORCER_REF
    ip = str(src_ip or "").strip()
    if not ip:
        return json.dumps({"status": "error", "action": "unban", "message": "Empty IP"})

    if ENFORCER_REF is not None:
        try:
            ENFORCER_REF.unban_ip(ip)
            return json.dumps({"status": "ok", "action": "unban", "src_ip": ip, "mode": "direct"})
        except Exception as err:
            return json.dumps({"status": "error", "action": "unban", "message": str(err)})

    try:
        aid = enqueue("unban", ip)
        return json.dumps({"status": "ok", "action": "unban", "src_ip": ip, "mode": "ipc", "action_id": aid})
    except Exception as err:
        return json.dumps({"status": "error", "action": "unban", "message": str(err)})


def execute_extend(src_ip, ttl_seconds=3600):
    global ENFORCER_REF
    ip = str(src_ip or "").strip()
    if not ip:
        return json.dumps({"status": "error", "action": "extend_ban", "message": "Empty IP"})

    try:
        ttl = max(60, min(int(ttl_seconds), 7 * 86400))
    except Exception:
        ttl = 3600

    if ENFORCER_REF is not None:
        try:
            if hasattr(ENFORCER_REF, "extend_ip"):
                ENFORCER_REF.extend_ip(ip, ttl)
            else:
                with ENFORCER_REF.lock:
                    ENFORCER_REF.ban_registry[ip] = time.time() + ttl
                    if ENFORCER_REF.blacklist_map is not None:
                        from prevent.enforcer import ip2int
                        key = ENFORCER_REF.blacklist_map.Key(ip2int(ip))
                        ENFORCER_REF.blacklist_map[key] = ENFORCER_REF.blacklist_map.Leaf(ttl)
            return json.dumps({
                "status": "ok",
                "action": "extend_ban",
                "src_ip": ip,
                "ttl_secs": ttl,
                "mode": "direct"
            })
        except Exception as err:
            return json.dumps({
                "status": "error",
                "action": "extend_ban",
                "message": str(err)
            })

    try:
        aid = enqueue("extend", ip, {"ttl": ttl})
        return json.dumps({
            "status": "ok",
            "action": "extend_ban",
            "src_ip": ip,
            "ttl_secs": ttl,
            "mode": "ipc",
            "action_id": aid
        })
    except Exception as err:
        return json.dumps({
            "status": "error",
            "action": "extend_ban",
            "message": str(err)
        })


def execute_rule(rule, evidence=None, slot=None):
    global ENFORCER_REF
    check = validate_rule(rule, evidence=evidence)
    if not check["ok"]:
        return json.dumps({
            "status": "rejected",
            "action": "add_rule",
            "reason": check["reason"],
            "latency_ms": check["latency_ms"]
        })

    if ENFORCER_REF is not None and hasattr(ENFORCER_REF, "add_rule"):
        res = ENFORCER_REF.add_rule(check["rule"], evidence=evidence, slot=slot)
        return json.dumps({"status": "ok" if res["ok"] else "error", "mode": "direct", **res})

    try:
        aid = enqueue("add_rule", "", {"rule": check["rule"], "evidence": evidence, "slot": slot})
        return json.dumps({
            "status": "ok",
            "action": "add_rule",
            "mode": "ipc",
            "action_id": aid,
            "rule": check["rule"],
            "latency_ms": check["latency_ms"]
        })
    except Exception as err:
        return json.dumps({"status": "error", "action": "add_rule", "message": str(err)})


def execute_command(cmd_str):
    cfg = load()
    if not cfg.get("security", {}).get("allow_command", False):
        return json.dumps({
            "status": "disabled",
            "message": "Shell command execution is disabled by security policy."
        })

    allowed = (
        "iptables", "tc", "ip",
        "ss", "nft", "conntrack"
    )
    cmd = str(cmd_str).strip()

    try:
        tokens = shlex.split(cmd)
    except Exception as err:
        return json.dumps({
            "status": "rejected",
            "message": f"Invalid command syntax: {err}"
        })

    if not tokens or tokens[0] not in allowed:
        return json.dumps({
            "status": "rejected",
            "message": "Command not in allowed network security tools list."
        })

    try:
        res = subprocess.run(
            tokens,
            shell=False,
            capture_output=True,
            text=True,
            timeout=5
        )
        return json.dumps({
            "status": "ok",
            "exit_code": res.returncode,
            "stdout": res.stdout.strip(),
            "stderr": res.stderr.strip()
        })
    except Exception as err:
        return json.dumps({
            "status": "error",
            "message": str(err)
        })
