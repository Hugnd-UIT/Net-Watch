import os
import re
import sys
import time
import json
import requests

from common.config import load as load_cfg
from common.storage import remember
from agent.guardrails import admit as guard_admit, verify as guard_verify
from agent.prompt import (
    SYSTEM_PROMPT,
    react_prompt,
    explain_prompt,
    mitigate_prompt
)

from tools.read import read_alert, read_flow, read_metrics
from tools.search import search_history, search_subnet
from tools.rag import lookup_mechanism, lookup_mitigation, lookup_description
from tools.execute import execute_unban, execute_extend, execute_command

CONFIG_PATH = os.path.join(
    os.path.dirname(__file__),
    '..',
    'configs',
    'config.yaml'
)

ENV_PATH = os.path.join(
    os.path.dirname(__file__),
    '..',
    '.env'
)

def normalize(
    val,
    fallback="SYN"
):
    if not val:
        return fallback
    clean = str(val).replace('*', '').replace('`', '').strip()
    paren_match = re.search(
        r'\(([^)]+)\)',
        clean
    )
    if paren_match:
        inner = paren_match.group(1).upper()
        if "UDPLAG" in inner or "LAG" in inner:
            return "UDP-Lag"
        if "NTP" in inner:
            return "NTP"
        if "DNS" in inner:
            return "DNS"
        if "SNMP" in inner:
            return "SNMP"
        if "SSDP" in inner:
            return "SSDP"
        if "LDAP" in inner:
            return "LDAP"
        if "MSSQL" in inner or "SQL" in inner:
            return "MSSQL"
        if "NETBIOS" in inner or "BIOS" in inner:
            return "NetBIOS"
        if "PORTMAP" in inner:
            return "Portmap"
        if "TFTP" in inner:
            return "TFTP"
        if "HTTP" in inner:
            return "HTTP"
        if "ICMP" in inner or "PING" in inner:
            return "ICMP"
        if "SCAN" in inner:
            return "Port Scan"
        if "BRUTE" in inner:
            return "Brute Force"
        if "WEB" in inner:
            return "Web Attack"
        if "BOT" in inner:
            return "Botnet"
        if "SYN" in inner:
            return "SYN"
        if "UDP" in inner:
            return "UDP"
    cleaned = re.sub(
        r'^(?:DDOS|ATTACK|TRAFFIC)[\s:\-_/]+',
        '',
        clean,
        flags=re.IGNORECASE
    ).strip()
    up = cleaned.upper().replace('-', '').replace('_', '').replace(' ', '')
    if "UDPLAG" in up or "LAG" in up:
        return "UDP-Lag"
    if "NTP" in up:
        return "NTP"
    if "DNS" in up:
        return "DNS"
    if "SNMP" in up:
        return "SNMP"
    if "SSDP" in up:
        return "SSDP"
    if "LDAP" in up:
        return "LDAP"
    if "MSSQL" in up or "SQL" in up:
        return "MSSQL"
    if "NETBIOS" in up or "BIOS" in up:
        return "NetBIOS"
    if "PORTMAP" in up:
        return "Portmap"
    if "TFTP" in up:
        return "TFTP"
    if "HTTP" in up:
        return "HTTP"
    if "ICMP" in up or "PING" in up:
        return "ICMP"
    if "SCAN" in up:
        return "Port Scan"
    if "BRUTE" in up:
        return "Brute Force"
    if "WEB" in up:
        return "Web Attack"
    if "BOT" in up:
        return "Botnet"
    if "SYN" in up:
        return "SYN"
    if "UDP" in up:
        return "UDP"
    if "DDOS" in up:
        return "DDoS"
    if "BENIGN" in up or "NORMAL" in up:
        return "Benign"
    return fallback


def parse(text, fallback="SYN"):
    raw = str(text or "").strip()
    data = None

    fenced = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", raw, flags=re.IGNORECASE)
    cand = fenced.group(1) if fenced else None
    if not cand:
        marker = re.search(r"Final JSON:\s*(\{[\s\S]*\})", raw, flags=re.IGNORECASE)
        if marker:
            cand = marker.group(1)
    if not cand:
        brace = re.search(r"(\{[\s\S]*\"decision\"[\s\S]*\})", raw)
        if brace:
            cand = brace.group(1)

    if cand:
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict) and "decision" in obj:
                data = obj
        except Exception:
            data = None

    if data is not None:
        dec = str(data.get("decision", "KEEP_BLOCK") or "KEEP_BLOCK").strip().upper()
        if dec not in ("KEEP_BLOCK", "UNBLOCK"):
            dec = "KEEP_BLOCK"

        cls = str(data.get("classification", "") or "").strip().upper()
        if cls not in ("TRUE_POSITIVE", "MISCLASSIFIED_ATTACK", "FALSE_POSITIVE"):
            cls = "FALSE_POSITIVE" if dec == "UNBLOCK" else "TRUE_POSITIVE"

        corr = str(data.get("corrected_attack", "") or "").strip()
        if dec == "UNBLOCK":
            corr = "Benign"
        elif not corr or corr.upper() == "NONE":
            corr = normalize(fallback, fallback=fallback)
        else:
            corr = normalize(corr, fallback=fallback)

        quotes = data.get("key_evidence", [])
        if isinstance(quotes, str):
            quotes = [quotes]
        elif not isinstance(quotes, list):
            quotes = []
        quotes = [str(q).strip() for q in quotes if str(q).strip()]

        reason = str(data.get("reason", "") or "").strip()
        if "misclass" in reason.lower() and cls == "TRUE_POSITIVE" and dec == "KEEP_BLOCK":
            cls = "MISCLASSIFIED_ATTACK"

        return {
            "decision": dec,
            "classification": cls,
            "corrected_attack": corr,
            "key_evidence": quotes,
            "reason": reason,
            "structured": True
        }

    # Legacy regex fallback
    dec = "KEEP_BLOCK"
    match_ans = re.search(r"Final Answer:\s*[*_]*([A-Z_]+)", raw)
    if match_ans:
        val = match_ans.group(1).strip().upper()
        if val in ("KEEP_BLOCK", "UNBLOCK"):
            dec = val

    cls = "FALSE_POSITIVE" if dec == "UNBLOCK" else "TRUE_POSITIVE"
    match_class = re.search(r"Classification:\s*[*_]*([A-Z_]+)", raw)
    if match_class:
        cls = match_class.group(1).strip().upper()

    corr = "Benign" if dec == "UNBLOCK" else fallback
    match_attack = re.search(r"Corrected_Attack:\s*[*_]*([^\n*]+)", raw)
    if match_attack:
        val = match_attack.group(1).strip().replace('*', '').strip()
        if val.upper() != "NONE":
            corr = val

    if dec == "UNBLOCK":
        corr = "Benign"
    else:
        corr = normalize(corr, fallback=fallback)

    match_reason = re.search(
        r"Reason:\s*([\s\S]+?)(?=\n\s*(?:Final Answer|Final JSON|Classification|Corrected_Attack|Action|Thought)|$)",
        raw
    )
    if match_reason:
        reason = match_reason.group(1).strip()
    else:
        parts = raw.split("Final Answer:")
        reason = parts[0].strip() if len(parts) > 1 else raw

    if "misclass" in reason.lower() and cls == "TRUE_POSITIVE" and dec == "KEEP_BLOCK":
        cls = "MISCLASSIFIED_ATTACK"

    return {
        "decision": dec,
        "classification": cls,
        "corrected_attack": corr,
        "key_evidence": [],
        "reason": reason,
        "structured": False
    }


class Engine:

    def __init__(self, config_file=None):
        self.cfg_file = config_file or CONFIG_PATH
        self.cfg = {}
        self.url = ""
        self.model = ""
        self.api_key = ""
        self.timeout = 60
        self.temperature = 0.1
        self.tools = {
            "read_alert": read_alert,
            "read_flow": read_flow,
            "read_metrics": read_metrics,
            "search_history": search_history,
            "search_subnet": search_subnet,
            "lookup_mechanism": lookup_mechanism,
            "lookup_description": lookup_description,
            "lookup_mitigation": lookup_mitigation,
            "execute_unban": execute_unban,
            "execute_extend": execute_extend
        }
        self.load_config()

    def load_config(self):
        self.cfg = load_cfg(path=self.cfg_file, env=ENV_PATH)
        llm = self.cfg.get("llm", {})
        sec = self.cfg.get("security", {})

        self.url = llm.get("url") or ""
        self.model = llm.get("model") or ""
        self.api_key = llm.get("api_key") or ""
        self.timeout = int(llm.get("timeout", 60))
        self.temperature = float(llm.get("temperature", 0.1))

        if sec.get("allow_command", False):
            self.tools["execute_command"] = execute_command

        if not self.api_key:
            raise RuntimeError("LLM_API_KEY is not configured in environment or configs/config.yaml")

        if not self.url:
            raise RuntimeError("LLM_URL endpoint is not specified.")

        if not self.model:
            raise RuntimeError("LLM_MODEL is not configured.")

        if self.url and not self.url.endswith("/chat/completions"):
            self.url = self.url.rstrip("/") + "/chat/completions"

    def query(self, prompt, system=SYSTEM_PROMPT, messages=None):
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }

        if messages is None:
            msgs = [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt}
            ]
        else:
            msgs = messages

        payload = {
            "model": self.model,
            "messages": msgs,
            "temperature": self.temperature,
            "stream": False
        }

        resp = None
        last_err = None
        for attempt in range(5):
            try:
                resp = requests.post(
                    self.url,
                    headers=headers,
                    json=payload,
                    timeout=self.timeout
                )
                if resp.status_code == 200:
                    break
                if resp.status_code in (409, 429):
                    time.sleep(4)
            except Exception as exc:
                last_err = exc
            time.sleep(2)

        if not resp or resp.status_code != 200:
            err_msg = resp.text if resp else str(last_err or "No response")
            code = resp.status_code if resp else 0
            raise RuntimeError(f"LLM API request failed [{code}]: {err_msg}")

        data = resp.json()
        choices = data.get("choices", [])
        if not choices:
            raise RuntimeError("LLM API returned empty choices list.")

        msg = choices[0].get("message", {}) or {}
        text = msg.get("content") or msg.get("reasoning_content") or ""
        return str(text).strip()

    def dispatch(self, action_name, action_input):
        if action_name == "execute_unban":
            return (
                "Policy: Direct execute_unban is gated. "
                "Issue Final JSON with decision='UNBLOCK' and verbatim key_evidence "
                "so the Safety Gate can verify invariants first."
            )

        func = self.tools.get(action_name)
        if not func:
            return f"Error: Tool '{action_name}' is not recognized. Valid tools: {list(self.tools.keys())}"

        clean_arg = action_input.strip().strip("'").strip('"')
        try:
            if "," in clean_arg:
                parts = []
                for p in clean_arg.split(","):
                    val = p.strip().strip("'").strip('"')
                    if "=" in val:
                        val = val.split("=", 1)[1].strip().strip("'").strip('"')
                    parts.append(val)
                return func(*parts)
            elif clean_arg:
                val = clean_arg
                if "=" in val:
                    val = val.split("=", 1)[1].strip().strip("'").strip('"')
                return func(val)
            else:
                return func()
        except Exception as err:
            return f"Error executing tool '{action_name}': {err}"

    def _finalize(self, alert, response, msgs, history, pack, subnet_obs, step):
        fallback = alert.get("reason", "SYN")
        verdict = parse(response, fallback=fallback)

        # 1 self-correction retry if output was not valid JSON or missed key_evidence
        if not verdict.get("structured") or not verdict.get("key_evidence"):
            msgs.append({"role": "assistant", "content": response})
            msgs.append({
                "role": "user",
                "content": (
                    "Observation: Format error — respond with valid `Final JSON:` containing "
                    "decision, classification, corrected_attack, key_evidence (at least 1 exact verbatim quote "
                    "from the Evidence Pack or Observations), and reason."
                )
            })
            retry = self.query("", messages=msgs)
            fixed = parse(retry, fallback=fallback)
            if fixed.get("structured"):
                response = retry
                verdict = fixed

        checked = guard_verify(
            alert,
            verdict,
            pack=pack,
            subnet=subnet_obs,
            cfg=self.cfg
        )

        if checked["decision"] == "UNBLOCK" and checked.get("override") == "SAFE_UNBLOCK":
            execute_unban(alert.get("src_ip", ""))

        history.append({"role": "assistant", "content": response})

        result = {
            "decision": checked["decision"],
            "classification": checked["classification"],
            "corrected_attack": checked["corrected_attack"],
            "reason": checked["reason"],
            "key_evidence": checked.get("key_evidence", []),
            "override": checked.get("override", "NONE"),
            "guard_note": checked.get("guard_note", ""),
            "faithful": checked.get("faithful", 0.0),
            "band": checked.get("band", ""),
            "harm_blocked": checked.get("harm_blocked", False),
            "steps": step,
            "history": history
        }

        feats = alert.get("features")
        if isinstance(feats, list) and len(feats) == 26:
            ok, score = guard_admit(result, alert)
            if ok:
                try:
                    remember(
                        label=result["corrected_attack"],
                        features=feats,
                        conf=score,
                        faithful=result["faithful"]
                    )
                except Exception:
                    pass

        return result

    def react(self, alert, max_steps=5):
        history = []
        subnet_obs = None

        user_prompt = react_prompt(alert)
        pack_parts = [user_prompt]
        msgs = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt}
        ]

        for step in range(1, max_steps + 1):
            response = self.query("", messages=msgs)

            match_action = re.search(
                r"Action:\s*[`'\"]?([a-zA-Z0-9_]+)[`'\"]?\s*(?:\((.*?)\)|:\s*([^\n]+))",
                response
            )
            tools_count = len([
                h for h in history
                if h.get("role") == "user" and h.get("content", "").startswith("Observation:")
            ])

            if match_action:
                action_name = match_action.group(1).strip()
                action_input = (match_action.group(2) or match_action.group(3) or "").strip()
                obs = self.dispatch(action_name, action_input)
                pack_parts.append(obs)

                if action_name == "search_subnet":
                    try:
                        subnet_obs = json.loads(obs)
                    except Exception:
                        pass

                history.append({"role": "assistant", "content": response})
                history.append({"role": "user", "content": f"Observation: {obs}"})
                msgs.append({"role": "assistant", "content": response})
                msgs.append({"role": "user", "content": f"Observation: {obs}"})
                continue

            is_final = (
                "Final JSON:" in response
                or "Final Answer:" in response
                or '"decision"' in response
            )
            if is_final:
                if tools_count < 2 and step < max_steps:
                    msgs.append({"role": "assistant", "content": response})
                    msgs.append({
                        "role": "user",
                        "content": "Observation: Rule violation - you must call at least 2 tools (e.g. read_alert, search_history) before issuing Final JSON. Please call a tool now."
                    })
                    continue

                return self._finalize(
                    alert,
                    response,
                    msgs,
                    history,
                    "\n".join(pack_parts),
                    subnet_obs,
                    step
                )

            msgs.append({"role": "assistant", "content": response})
            msgs.append({
                "role": "user",
                "content": "Observation: Please proceed by specifying Thought: and Action: tool_name(argument), or Final JSON: {...}."
            })

        msgs.append({
            "role": "user",
            "content": "Evidence gathering complete. Provide your Final JSON now with decision, classification, corrected_attack, key_evidence, and reason."
        })
        response = self.query("", messages=msgs)

        return self._finalize(
            alert,
            response,
            msgs,
            history,
            "\n".join(pack_parts),
            subnet_obs,
            max_steps
        )

    def explain(self, alert, packets=None):
        attack = alert.get("reason", "DDoS")
        desc = lookup_description(attack)
        prompt = explain_prompt(alert, description=desc, packets=packets)
        return self.query(prompt)

    def mitigate(self, alert, device="iptables", packets=None):
        attack = alert.get("reason", "DDoS")
        desc = lookup_description(attack)
        prompt = mitigate_prompt(alert, description=desc, device=device, packets=packets)
        return self.query(prompt)