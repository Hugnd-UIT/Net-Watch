#!/usr/bin/env bash
# Micro-benchmark comparing Net-Watch eBPF/XDP (prevent/xdp.c) vs iptables DROP
# Requires Linux with BCC, iproute2, iptables, and hping3/pktgen (run with sudo).
set -euo pipefail

IFACE="${1:-lo}"
ATTACKER_IP="${2:-198.51.100.77}"
DURATION="${3:-15}"

echo "[*] Net-Watch Data Plane Micro-Benchmark (IFACE=${IFACE}, DURATION=${DURATION}s)"

measure_cpu() {
    awk '/^cpu / {print $2+$3+$4+$6+$7+$8, $5}' /proc/stat
}

echo "[1/2] Baseline: iptables INPUT DROP for ${ATTACKER_IP}"
iptables -I INPUT 1 -s "${ATTACKER_IP}" -j DROP
read -r busy1 idle1 < <(measure_cpu)
t0=$(date +%s%N)
timeout "${DURATION}" hping3 -S -p 80 --flood -a "${ATTACKER_IP}" 127.0.0.1 >/dev/null 2>&1 || true
t1=$(date +%s%N)
read -r busy2 idle2 < <(measure_cpu)
IPT_PKTS=$(iptables -L INPUT -v -n -x | awk -v ip="${ATTACKER_IP}" '$8==ip {print $1; exit}')
iptables -D INPUT -s "${ATTACKER_IP}" -j DROP
IPT_CPU=$(awk -v b1="$busy1" -v i1="$idle1" -v b2="$busy2" -v i2="$idle2" 'BEGIN {dt=(b2-b1)+(i2-i1); printf "%.2f", (dt>0 ? 100*(b2-b1)/dt : 0)}')
IPT_SECS=$(awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f", (b-a)/1e9}')
echo "    iptables dropped=${IPT_PKTS:-0} pkts in ${IPT_SECS}s | CPU=${IPT_CPU}%"

echo "[2/2] Net-Watch eBPF/XDP DROP (prevent/xdp.c)"
python3 - <<PY
import ctypes, subprocess, time
from prevent.enforcer import Enforcer, ip2int

enf = Enforcer("${IFACE}", "prevent/xdp.c")
assert enf.load_xdp(), "Failed to attach XDP"
try:
    enf.blacklist_map[enf.blacklist_map.Key(ip2int("${ATTACKER_IP}"))] = enf.blacklist_map.Leaf(300)
    t0 = time.perf_counter()
    subprocess.run(["timeout", "${DURATION}", "hping3", "-S", "-p", "80", "--flood", "-a", "${ATTACKER_IP}", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    dt = time.perf_counter() - t0
    vals = enf.stats_map[ctypes.c_uint32(0)]
    drops = sum(int(v.dropped_pkts) for v in vals)
    print(f"    XDP dropped={drops} pkts in {dt:.3f}s ({drops/max(dt,0.001):,.0f} pps)")
finally:
    enf.detach_xdp()
PY
