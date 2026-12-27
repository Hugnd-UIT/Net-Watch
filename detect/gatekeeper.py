import argparse
import base64
import hashlib
import math
import os
import socket
import struct
import sys
import time
import warnings

try:
    import fcntl
except ImportError:
    fcntl = None

warnings.filterwarnings('ignore')

import joblib
import numpy as np
import xgboost as xgb

try:
    from nfstream import NFStreamer
except ImportError:
    NFStreamer = None

FEATURES = [
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Total Length of Fwd Packets',
    'Total Length of Bwd Packets',
    'Fwd Packet Length Max',
    'Fwd Packet Length Min',
    'Fwd Packet Length Mean',
    'Bwd Packet Length Max',
    'Bwd Packet Length Mean',
    'Flow Bytes/s',
    'Flow Packets/s',
    'Flow IAT Mean',
    'Flow IAT Std',
    'Fwd IAT Mean',
    'Bwd IAT Mean',
    'SYN Flag Count',
    'RST Flag Count',
    'PSH Flag Count',
    'ACK Flag Count',
    'FIN Flag Count',
    'Init_Win_bytes_forward',
    'Init_Win_bytes_backward',
    'Active Mean',
    'Idle Mean',
    'Destination Port'
]

ROOT_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from common.config import load as load_cfg
from common.storage import bump
from agent.guardrails import route as route_band
from prevent.enforcer import Enforcer, Signature

CFG = load_cfg()
DET = CFG.get("detection", {})


PROTO_NAMES = {
    1: 'ICMP',
    6: 'TCP',
    17: 'UDP'
}


def proto_name(proto_num):
    return PROTO_NAMES.get(
        int(proto_num),
        str(proto_num)
    )


MODELS_DIR = os.path.join(
    ROOT_DIR,
    'models'
)

XGB_PATH = os.path.join(
    MODELS_DIR,
    'XGBoost.pkl'
)

ISO_PATH = os.path.join(
    MODELS_DIR,
    'IsolationForest.pkl'
)

LABELS_PATH = os.path.join(
    MODELS_DIR,
    'labels.pkl'
)

STATS_PATH = os.path.join(
    MODELS_DIR,
    'stats.pkl'
)

XDP_PATH = os.path.join(
    ROOT_DIR,
    'prevent',
    'xdp.c'
)



def parse_args():
    parser = argparse.ArgumentParser(
        description='XGBoost + IsolationForest + eBPF/XDP',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument(
        '-i',
        '--interface',
        default=DET.get('interface', 'eth0'),
        metavar='IFACE',
        help='Network interface to protect (default from config.yaml/.env)'
    )

    parser.add_argument(
        '--xdp',
        default=XDP_PATH,
        metavar='FILE',
        help=f'Path to XDP C source file (default: {XDP_PATH})'
    )

    return parser.parse_args()


def get_ips(ifname):
    import subprocess

    ips = set()

    try:
        res = subprocess.run(
            [
                'ip',
                '-4',
                'addr',
                'show',
                ifname
            ],
            capture_output=True,
            text=True,
            timeout=3
        )

        for line in res.stdout.splitlines():
            line = line.strip()

            if line.startswith('inet '):
                ip = line.split()[1]
                ip = ip.split('/')[0]

                ips.add(ip)

    except Exception:
        pass

    if not ips:
        try:
            sock = socket.socket(
                socket.AF_INET,
                socket.SOCK_DGRAM
            )

            try:
                addr = fcntl.ioctl(
                    sock.fileno(),
                    0x8915,
                    struct.pack(
                        '256s',
                        bytes(
                            ifname[:15],
                            'utf-8'
                        )
                    )
                )

                ip = socket.inet_ntoa(
                    addr[20:24]
                )

                ips.add(ip)

            finally:
                sock.close()

        except Exception:
            pass

    ips.add('127.0.0.1')

    return ips


def load_models():
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')

            xgb_model = joblib.load(
                XGB_PATH
            )

            iso_model = joblib.load(
                ISO_PATH
            )

            label_encoder = joblib.load(
                LABELS_PATH
            )

            stats = None
            if os.path.exists(STATS_PATH):
                stats = joblib.load(STATS_PATH)

        print(
            f"  [+] XGBoost model loaded: {type(xgb_model).__name__}"
        )
        print(
            f"      Path: {XGB_PATH}"
        )

        print(
            f"  [+] IsolationForest model loaded: {type(iso_model).__name__}"
        )
        print(
            f"      Path: {ISO_PATH}"
        )

        print(
            f"  [+] LabelEncoder loaded: {len(label_encoder.classes_)} classes"
        )
        print(
            f"      Path: {LABELS_PATH}"
        )

        if stats is not None:
            print(
                f"  [+] Baseline stats loaded: {len(stats)} features"
            )

        return xgb_model, iso_model, label_encoder, stats

    except Exception as exc:
        print(
            f"  [-] Unable to load models: {exc}"
        )
        print(
            "  [-] Valid models and label encoder are required."
        )
        print(
            "  [-] Exiting system..."
        )
        sys.exit(1)


def extract_features(flow):
    duration_ms = float(
        getattr(
            flow,
            'bidirectional_duration_ms',
            0.0
        )
    )

    duration_us = duration_ms * 1000.0

    duration_s = max(
        duration_ms / 1000.0,
        0.001
    )

    fwd_pkts = float(
        getattr(
            flow,
            'src2dst_packets',
            0
        )
    )

    bwd_pkts = float(
        getattr(
            flow,
            'dst2src_packets',
            0
        )
    )

    total_pkts = fwd_pkts + bwd_pkts

    fwd_bytes = float(
        getattr(
            flow,
            'src2dst_bytes',
            0
        )
    )

    bwd_bytes = float(
        getattr(
            flow,
            'dst2src_bytes',
            0
        )
    )

    total_bytes = fwd_bytes + bwd_bytes

    fwd_max = float(
        getattr(
            flow,
            'src2dst_max_ps',
            0.0
        )
    )

    fwd_min = float(
        getattr(
            flow,
            'src2dst_min_ps',
            0.0
        )
    )

    fwd_mean = float(
        getattr(
            flow,
            'src2dst_mean_ps',
            0.0
        )
    )

    bwd_max = float(
        getattr(
            flow,
            'dst2src_max_ps',
            0.0
        )
    )

    bwd_mean = float(
        getattr(
            flow,
            'dst2src_mean_ps',
            0.0
        )
    )

    byte_rate = total_bytes / duration_s
    pkt_rate = total_pkts / duration_s

    iat_mean = (
        float(
            getattr(
                flow,
                'bidirectional_mean_piat_ms',
                0.0
            )
        )
        * 1000.0
    )

    if iat_mean == 0.0 and total_pkts > 1:
        iat_mean = duration_us / (total_pkts - 1)

    iat_std = (
        float(
            getattr(
                flow,
                'bidirectional_stddev_piat_ms',
                0.0
            )
        )
        * 1000.0
    )

    fwd_iat = (
        float(
            getattr(
                flow,
                'src2dst_mean_piat_ms',
                0.0
            )
        )
        * 1000.0
    )

    if fwd_iat == 0.0 and fwd_pkts > 1:
        fwd_dur = float(
            getattr(
                flow,
                'src2dst_duration_ms',
                0.0
            )
        )
        fwd_iat = (fwd_dur * 1000.0) / (fwd_pkts - 1)

    bwd_iat = (
        float(
            getattr(
                flow,
                'dst2src_mean_piat_ms',
                0.0
            )
        )
        * 1000.0
    )

    if bwd_iat == 0.0 and bwd_pkts > 1:
        bwd_dur = float(
            getattr(
                flow,
                'dst2src_duration_ms',
                0.0
            )
        )
        bwd_iat = (bwd_dur * 1000.0) / (bwd_pkts - 1)

    syn_count = float(
        getattr(
            flow,
            'bidirectional_syn_packets',
            0
        )
    )

    rst_count = float(
        getattr(
            flow,
            'bidirectional_rst_packets',
            0
        )
    )

    psh_count = float(
        getattr(
            flow,
            'bidirectional_psh_packets',
            0
        )
    )

    ack_count = float(
        getattr(
            flow,
            'bidirectional_ack_packets',
            0
        )
    )

    fin_count = float(
        getattr(
            flow,
            'bidirectional_fin_packets',
            0
        )
    )

    win_fwd = float(
        getattr(
            flow,
            'src2dst_init_win',
            0
        )
    )

    win_bwd = float(
        getattr(
            flow,
            'dst2src_init_win',
            0
        )
    )

    active_mean = (
        float(
            getattr(
                flow,
                'bidirectional_mean_active_ms',
                0.0
            )
        )
        * 1000.0
    )

    idle_mean = (
        float(
            getattr(
                flow,
                'bidirectional_mean_idle_ms',
                0.0
            )
        )
        * 1000.0
    )

    dst_port = float(
        getattr(
            flow,
            'dst_port',
            0
        )
    )

    features = np.array(
        [[
            duration_us,
            fwd_pkts,
            bwd_pkts,
            fwd_bytes,
            bwd_bytes,
            fwd_max,
            fwd_min,
            fwd_mean,
            bwd_max,
            bwd_mean,
            byte_rate,
            pkt_rate,
            iat_mean,
            iat_std,
            fwd_iat,
            bwd_iat,
            syn_count,
            rst_count,
            psh_count,
            ack_count,
            fin_count,
            win_fwd,
            win_bwd,
            active_mean,
            idle_mean,
            dst_port
        ]],
        dtype=np.float32
    )

    features = np.nan_to_num(
        features,
        nan=0.0,
        posinf=0.0,
        neginf=0.0
    )

    return features


def flow_id(src, dst, sport, dport, proto, seed=0):
    """Canonical Corelight Community ID v1 (byte-identical to Suricata & Zeek)."""
    try:
        a = socket.inet_aton(str(src))
        b = socket.inet_aton(str(dst))
    except OSError:
        raw = f"{src}:{sport}-{dst}:{dport}/{proto}".encode("utf-8")
        return "1:" + base64.b64encode(hashlib.sha1(raw).digest()).decode("ascii")

    p1, p2 = int(sport or 0) & 0xFFFF, int(dport or 0) & 0xFFFF
    if (a, p1) > (b, p2):
        a, b = b, a
        p1, p2 = p2, p1

    buf = struct.pack("!H4s4sBBHH", int(seed) & 0xFFFF, a, b, int(proto) & 0xFF, 0, p1, p2)
    return "1:" + base64.b64encode(hashlib.sha1(buf).digest()).decode("ascii")


def zscore(vec, stats, top=5):
    if not stats:
        return {}
    arr = np.asarray(vec, dtype=np.float64).reshape(-1)
    devs = []
    for idx, name in enumerate(FEATURES):
        if idx >= len(arr):
            break
        info = stats.get(name)
        if not isinstance(info, dict):
            continue
        std = float(info.get('std', 0.0) or 0.0)
        mean = float(info.get('mean', 0.0) or 0.0)
        if std <= 1e-9:
            continue
        z = (float(arr[idx]) - mean) / std
        if math.isfinite(z):
            devs.append((name, round(z, 2)))
    devs.sort(key=lambda x: abs(x[1]), reverse=True)
    return dict(devs[:top])


def score(vec, model, iso, enc, stats=None, flow=None, cfg=None):
    det = (cfg or CFG).get("detection", {})
    arr = np.asarray(vec, dtype=np.float32)
    if arr.ndim == 1:
        arr = arr.reshape(1, -1)

    probs = None
    shap_map = {}
    if hasattr(model, 'predict') and 'Booster' in type(model).__name__:
        dmat = xgb.DMatrix(arr, feature_names=FEATURES)
        raw = np.asarray(model.predict(dmat), dtype=np.float64)
        if raw.ndim == 2:
            probs = raw[0]
            pred = int(np.argmax(probs))
        else:
            pred = int(raw[0])
    elif hasattr(model, 'predict_proba'):
        probs = np.asarray(model.predict_proba(arr)[0], dtype=np.float64)
        pred = int(np.argmax(probs))
    else:
        raw = model.predict(arr)
        pred = int(raw[0]) if isinstance(raw, (list, np.ndarray)) else int(raw)

    conf = 0.0
    ent = 0.0
    top_preds = []
    if probs is not None and len(probs) > 0:
        safe = np.clip(probs, 1e-12, 1.0)
        safe = safe / np.sum(safe)
        conf = round(float(np.max(safe)), 4)
        ent = round(
            float(-np.sum(safe * np.log(safe)) / max(math.log(len(safe)), 1.0)),
            4
        )
        order = np.argsort(safe)[::-1][:3]
        for idx in order:
            lbl = str(enc.inverse_transform([int(idx)])[0]) if enc is not None else f"Class {idx}"
            top_preds.append([lbl, round(float(safe[idx]), 4)])

    benign_idx = None
    if enc is not None and 'Benign' in enc.classes_:
        benign_idx = int(enc.transform(['Benign'])[0])

    attack = False
    reason = "Benign"
    if benign_idx is not None and pred != benign_idx:
        attack = True
        reason = str(enc.inverse_transform([pred])[0])
    elif benign_idx is None and pred != 0:
        attack = True
        reason = f"Class {pred}"

    iso_val = 0.0
    if iso is not None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            iso_val = round(float(iso.score_samples(arr)[0]), 4)
        offset = float(getattr(iso, 'offset_', -0.5))
        if not attack:
            syn = float(getattr(flow, 'bidirectional_syn_packets', arr[0][16])) if flow is not None else float(arr[0][16])
            ack = float(getattr(flow, 'bidirectional_ack_packets', arr[0][19])) if flow is not None else float(arr[0][19])
            rst = float(getattr(flow, 'bidirectional_rst_packets', arr[0][17])) if flow is not None else float(arr[0][17])
            if flow is not None:
                dur = max(float(getattr(flow, 'bidirectional_duration_ms', 1.0)) / 1000.0, 0.001)
                rate = float(getattr(flow, 'bidirectional_packets', 1)) / dur
            else:
                rate = float(arr[0][11])

            deep = bool(iso_val < (offset - float(det.get('iso_margin', 0.08))))
            flood = bool(
                (syn > int(det.get('flood_syn', 10)) and ack == 0)
                or (rst > int(det.get('flood_rst', 20)))
                or (rate > float(det.get('flood_pps', 1500.0)))
            )
            if deep and flood:
                attack = True
                reason = "Zero-Day"

    z_map = zscore(arr[0], stats, top=5) if attack else {}
    if attack and hasattr(model, 'predict') and 'Booster' in type(model).__name__:
        try:
            dmat = xgb.DMatrix(arr, feature_names=FEATURES)
            contribs = np.asarray(model.predict(dmat, pred_contribs=True), dtype=np.float64)
            if contribs.ndim == 3:
                vals = contribs[0, pred, :-1]
            else:
                vals = contribs[0, :-1]
            ranked = sorted(
                ((FEATURES[i], round(float(vals[i]), 4)) for i in range(len(FEATURES))),
                key=lambda x: abs(x[1]),
                reverse=True
            )
            shap_map = dict(ranked[:5])
        except Exception:
            shap_map = {}

    band = route_band(
        {"reason": reason, "ml_conf": conf, "ml_entropy": ent},
        cfg=cfg or CFG
    ) if attack else "BENIGN"

    return {
        "attack": attack,
        "reason": reason,
        "ml_conf": conf,
        "ml_entropy": ent,
        "top_preds": top_preds,
        "iso_score": iso_val,
        "z_scores": z_map,
        "shap": shap_map,
        "band": band
    }


def reload(state):
    updated = False
    for key, path in (("xgb", XGB_PATH), ("iso", ISO_PATH)):
        if not os.path.exists(path):
            continue
        try:
            mtime = os.path.getmtime(path)
            if mtime > state.get(f"{key}_mtime", 0.0):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    state[key] = joblib.load(path)
                state[f"{key}_mtime"] = mtime
                updated = True
        except Exception:
            pass
    return updated


def _banner(
    title,
    width=65
):
    print(
        f"\n  {'─' * width}"
    )
    print(
        f"  {title}"
    )
    print(
        f"  {'─' * width}"
    )


def main():
    args = parse_args()
    interface = args.interface

    print()
    print(
        "  ╔" + "═" * 65 + "╗"
    )
    print(
        f"  ║{'XGBoost + IsolationForest + eBPF/XDP':^65}║"
    )
    print(
        f"  ║{f'Interface : {interface}':^65}║"
    )
    print(
        "  ╚" + "═" * 65 + "╝"
    )
    print()

    _banner(
        "1/4  INITIALIZING eBPF/XDP..."
    )

    enforcer = Enforcer(
        interface,
        getattr(args, 'xdp', XDP_PATH)
    )

    if not enforcer.load_xdp():
        return

    _banner(
        "WHITELIST"
    )

    enforcer.load_whitelist()

    _banner(
        "2/4  INITIALIZING HISTORY..."
    )

    print(
        "  [+] History initialized"
    )

    _banner(
        "3/4  INITIALIZING MACHINE LEARNING..."
    )

    xgb_model, iso_model, label_encoder, stats = load_models()
    models_state = {
        "xgb": xgb_model,
        "iso": iso_model,
        "xgb_mtime": os.path.getmtime(XGB_PATH) if os.path.exists(XGB_PATH) else 0.0,
        "iso_mtime": os.path.getmtime(ISO_PATH) if os.path.exists(ISO_PATH) else 0.0
    }
    last_check = time.time()

    _banner(
        "4/4  CONFIGURING EGRESS..."
    )

    local_ips = get_ips(
        interface
    )

    print(
        f"  [+] IPs: {', '.join(sorted(local_ips))}"
    )

    print()
    print(
        "  ╔" + "═" * 65 + "╗"
    )
    print(
        "  ║                         MONITORING...                           ║"
    )
    print(
        "  ╚" + "═" * 65 + "╝"
    )
    print()

    try:
        streamer = NFStreamer(
            source=interface,
            active_timeout=int(DET.get('active_timeout', 1)),
            idle_timeout=int(DET.get('idle_timeout', 1)),
            statistical_analysis=True
        )

        for flow in streamer:
            try:
                now = time.time()
                if now - last_check >= 30.0:
                    last_check = now
                    if reload(models_state):
                        xgb_model = models_state["xgb"]
                        iso_model = models_state["iso"]
                        print("  [*] Hot-reloaded updated ML models")

                if ":" in flow.src_ip:
                    continue

                if interface != 'lo' and flow.src_ip in local_ips:
                    continue

                if enforcer.check_blacklist(flow.src_ip):
                    continue

                features = extract_features(flow)
                res = score(
                    features,
                    xgb_model,
                    iso_model,
                    label_encoder,
                    stats=stats,
                    flow=flow,
                    cfg=CFG
                )
                is_attack = res["attack"]
                reason = res["reason"]

                if not is_attack:
                    try:
                        bump("benign_flows", 1.0)
                    except Exception:
                        pass

                if is_attack:
                    if not enforcer.check_whitelist(flow.src_ip):
                        dur = max(
                            float(getattr(flow, 'bidirectional_duration_ms', 1.0)) / 1000.0,
                            0.001
                        )
                        fwd = float(getattr(flow, 'src2dst_packets', 0))
                        bwd = float(getattr(flow, 'dst2src_packets', 0))
                        bytes_total = float(getattr(flow, 'src2dst_bytes', 0)) + float(getattr(flow, 'dst2src_bytes', 0))
                        sig = Signature(
                            src_ip=flow.src_ip,
                            protocol=proto_name(flow.protocol),
                            dst_port=int(getattr(flow, "dst_port", 0)),
                            fwd_mean=float(getattr(flow, "src2dst_mean_ps", 0.0)),
                            pps=float(getattr(flow, 'bidirectional_packets', 1)) / dur,
                            reason=reason,
                            features=features[0].tolist(),
                            fwd_pkts=int(fwd),
                            bwd_pkts=int(bwd),
                            syn_count=int(getattr(flow, 'bidirectional_syn_packets', 0)),
                            ack_count=int(getattr(flow, 'bidirectional_ack_packets', 0)),
                            rst_count=int(getattr(flow, 'bidirectional_rst_packets', 0)),
                            dur_ms=float(getattr(flow, 'bidirectional_duration_ms', 0.0)),
                            bytes_s=bytes_total / dur,
                            ml_conf=res["ml_conf"],
                            ml_entropy=res["ml_entropy"],
                            top_preds=res["top_preds"],
                            iso_score=res["iso_score"],
                            z_scores=res["z_scores"],
                            band=res["band"]
                        )

                        count, ttl_secs = enforcer.block_ip(sig)

                        ttl_label = (
                            f"{ttl_secs // 3600}h"
                            if ttl_secs >= 3600
                            else f"{ttl_secs // 60}m"
                        )

                        prefix = "[ZERO-DAY]" if reason == "Zero-Day" else "[BLOCK]"

                        print(
                            f"  {prefix:<10} {flow.src_ip:<16} "
                            f"{reason:<16} "
                            f"│ ban {ttl_label:<4} "
                            f"│ offense #{count}"
                        )

            except Exception as flow_err:
                print(
                    f"  [-] Flow error ({flow.src_ip}): {flow_err}"
                )

    except KeyboardInterrupt:
        print(
            "\n  [~] Cleaning up..."
        )

    except Exception as exc:
        print(
            f"\n  [✗] Fatal error: {exc}"
        )

    finally:
        print(
            "  [*] Shutting down..."
        )
        enforcer.detach_xdp()


if __name__ == "__main__":
    main()