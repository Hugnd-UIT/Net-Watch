import re
import math
import json


KNOWLEDGE = {
    "SYN": {
        "mitre": "T1499.001",
        "aliases": ["syn flood", "tcp syn", "half-open"],
        "mechanism": "TCP SYN Flood targets the stateful nature of the Transmission Control Protocol (RFC 793) 3-way handshake. The attacker transmits a rapid barrage of TCP SYN packets with spoofed source IP addresses or ignores subsequent server responses. Upon receiving each SYN packet, the victim allocates kernel memory for a Transmission Control Block (TCB) in the half-open SYN_RECV state and returns a SYN-ACK packet. Because the attacker never returns the final ACK, these half-open connections remain held until timeout, completely exhausting the operating system listen backlog queue (tcp_max_syn_backlog). Flow telemetry exhibits a severely skewed SYN-to-ACK packet ratio approaching infinity, repetitive minimal packet sizes of 40-60 bytes without payload, randomized ephemeral source ports, and sub-millisecond inter-arrival intervals.",
        "port": 80,
        "protocol": "TCP",
        "factor": "N/A",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p tcp --syn --dport 80 -m limit --limit 20/s --limit-burst 50 -j ACCEPT\niptables -A INPUT -p tcp --syn --dport 80 -j DROP",
        "cisco": "ip tcp intercept list 100\nip tcp intercept max-incomplete high 1000 low 800\nip tcp intercept connection-timeout 30",
        "tc": "tc qdisc add dev eth0 root handle 1: htb default 10\ntc class add dev eth0 parent 1: classid 1:10 htb rate 50mbit ceil 100mbit"
    },
    "UDP": {
        "mitre": "T1498.001",
        "aliases": ["udp flood", "drdos_udp", "volumetric udp"],
        "mechanism": "Volumetric UDP Flood abuses the connectionless nature of the User Datagram Protocol (RFC 768). The adversary inundates targeted host interfaces or randomized high ports (1024-65535) with massive volumes of UDP datagrams. Because UDP lacks handshaking or congestion control, the victim OS checks listening sockets and emits ICMP Port Unreachable packets, rapidly exhausting CPU softirqs, sk_buff receive buffers, and physical link bandwidth. Telemetry indicates a drastic surge in PPS and BPS, zero TCP flags, uniformly distributed destination ports, and near-zero inter-packet arrival jitter.",
        "port": 80,
        "protocol": "UDP",
        "factor": "1x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp -m limit --limit 100/s --limit-burst 200 -j ACCEPT\niptables -A INPUT -p udp -j DROP",
        "cisco": "access-list 101 deny udp any any eq 80\nrate-limit input 10000000 10000 20000 conform-action transmit exceed-action drop",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip protocol 17 0xff flowid 1:10"
    },
    "UDP-Lag": {
        "mitre": "T1498.001",
        "aliases": ["udplag", "udp lag", "packet stuttering"],
        "mechanism": "UDP-Lag (packet stuttering or desynchronization flooding) targets real-time UDP interactive services such as gaming, VoIP, and streaming. Attackers craft bursts of oversized UDP packets near or exceeding MTU, often triggering IP fragmentation (RFC 791). Interleaving high-frequency micro-bursts with intermittent pauses evades steady-state rate limits while inducing buffer bloat, queue delay, and packet loss. Telemetry reveals high variance in packet arrival intervals (IAT Std) and packet lengths near 1400-1500 bytes.",
        "port": 80,
        "protocol": "UDP",
        "factor": "1x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp -m length --length 1400:65535 -j DROP",
        "cisco": "access-list 101 deny udp any any range 1024 65535\nrate-limit input 5000000 5000 10000 conform-action transmit exceed-action drop",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip protocol 17 0xff match u16 0x0578 0xffff at 2 flowid 1:10"
    },
    "ICMP": {
        "mitre": "T1498.001",
        "aliases": ["ping flood", "icmp flood", "smurf"],
        "mechanism": "ICMP Echo Flood (Ping Flood) saturates network links and host compute resources with overwhelming ICMP Echo Request packets (RFC 792, Type 8 Code 0). The victim kernel processes each request and generates an ICMP Echo Reply (Type 0 Code 0), triggering CPU interrupt saturation and NIC ring buffer exhaustion. Flow signatures show high PPS on protocol 1 with uniform packet sizes.",
        "port": 0,
        "protocol": "ICMP",
        "factor": "1x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 1/s -j ACCEPT\niptables -A INPUT -p icmp --icmp-type echo-request -j DROP",
        "cisco": "access-list 101 deny icmp any any echo\naccess-list 101 permit icmp any any echo-reply",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip protocol 1 0xff flowid 1:10"
    },
    "DNS": {
        "mitre": "T1498.002",
        "aliases": ["drdos_dns", "dns amplification", "edns0"],
        "mechanism": "DrDoS DNS Amplification exploits open recursive DNS resolvers (RFC 1035, EDNS0 RFC 6891). Attackers send small 40-60 byte ANY/TXT/DNSSEC queries with spoofed victim source IP; resolvers return 1500-4000+ byte responses directly to the victim (28x-54x amplification). Telemetry exhibits heavy UDP traffic associated with port 53, MTU-clamped packet lengths, and extreme byte asymmetry.",
        "port": 53,
        "protocol": "UDP",
        "factor": "28x-54x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 53 -m length --length 512:65535 -j DROP\niptables -A INPUT -p udp --dport 53 -m string --hex-string '|0000ff0001|' --algo bm -j DROP",
        "cisco": "access-list 101 deny udp any eq 53 any\nrate-limit input 2000000 5000 10000 conform-action transmit exceed-action drop",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 53 0xffff flowid 1:10"
    },
    "NTP": {
        "mitre": "T1498.002",
        "aliases": ["drdos_ntp", "ntp amplification", "monlist"],
        "mechanism": "DrDoS NTP Amplification exploits NTP daemons (RFC 5905) supporting the private mode 7 monlist diagnostic command (CVE-2013-5211). An 8-byte spoofed query triggers up to 100 consecutive 440-482 byte UDP packets per reflector (556x-1000x amplification). Telemetry shows concentrated UDP port 123 flows with constant ~468 byte payloads and rapid bursts.",
        "port": 123,
        "protocol": "UDP",
        "factor": "556x-1000x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 123 -m length --length 400:65535 -j DROP\niptables -A INPUT -p udp --dport 123 -m string --hex-string '|1700032a|' --algo bm -j DROP",
        "cisco": "access-list 101 deny udp any eq 123 any\nntp disable",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 123 0xffff flowid 1:10"
    },
    "SNMP": {
        "mitre": "T1498.002",
        "aliases": ["drdos_snmp", "snmp reflection", "getbulk"],
        "mechanism": "SNMP Reflection Amplification leverages public SNMP agents (RFC 1157, RFC 3416) on UDP port 161 with default community strings ('public'). Spoofed GetBulkRequest queries return full MIB trees (6x-11x amplification). Telemetry shows sustained UDP port 161 flows with elevated payload sizes.",
        "port": 161,
        "protocol": "UDP",
        "factor": "6x-11x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 161 -j DROP\niptables -A INPUT -p udp --dport 161 -m string --string 'public' --algo bm -j DROP",
        "cisco": "no snmp-server community public RO\naccess-list 101 deny udp any eq 161 any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 161 0xffff flowid 1:10"
    },
    "SSDP": {
        "mitre": "T1498.002",
        "aliases": ["drdos_ssdp", "upnp", "m-search"],
        "mechanism": "SSDP Amplification exploits UPnP devices exposed on UDP port 1900. Forged M-SEARCH discovery requests ('ssdp:all') elicit verbose HTTP-like XML device descriptions (~30x amplification). Telemetry shows volumetric UDP port 1900 streams containing HTTP/1.1 200 OK and LOCATION headers over UDP.",
        "port": 1900,
        "protocol": "UDP",
        "factor": "30x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 1900 -j DROP\niptables -A INPUT -p udp --dport 1900 -j DROP",
        "cisco": "access-list 101 deny udp any eq 1900 any\naccess-list 101 deny udp any any eq 1900",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 1900 0xffff flowid 1:10"
    },
    "LDAP": {
        "mitre": "T1498.002",
        "aliases": ["drdos_ldap", "cldap", "ldap amplification"],
        "mechanism": "CLDAP Reflection abuses public LDAP/Active Directory services on UDP port 389 (RFC 2251, RFC 4511). Small ~60-byte rootDSE search requests reflect multi-kilobyte directory metadata (46x-55x amplification). Telemetry shows concentrated UDP port 389 traffic with large average packet sizes (1200-1400 bytes) and extreme byte/packet ratios.",
        "port": 389,
        "protocol": "UDP",
        "factor": "46x-55x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 389 -j DROP\niptables -A INPUT -p udp --dport 389 -j DROP",
        "cisco": "access-list 101 deny udp any eq 389 any\naccess-list 101 deny udp any any eq 389",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 389 0xffff flowid 1:10"
    },
    "MSSQL": {
        "mitre": "T1498.002",
        "aliases": ["drdos_mssql", "mc-sqlr", "sql browser"],
        "mechanism": "Microsoft SQL Server Resolution Protocol (MC-SQLR) Amplification abuses SQL Server Browser on UDP port 1434. A 1-byte opcode 0x02 request reflects semicolon-delimited instance metadata (25x amplification). Telemetry shows volumetric UDP port 1434 flows directed at victim ports.",
        "port": 1434,
        "protocol": "UDP",
        "factor": "25x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 1434 -j DROP\niptables -A INPUT -p udp --dport 1434 -j DROP",
        "cisco": "access-list 101 deny udp any eq 1434 any\naccess-list 101 deny udp any any eq 1434",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 1434 0xffff flowid 1:10"
    },
    "NetBIOS": {
        "mitre": "T1498.002",
        "aliases": ["drdos_netbios", "nbns"],
        "mechanism": "NetBIOS Name Service (NBNS) Reflection exploits UDP port 137 (RFC 1002). Forged 50-byte wildcard Node Status Queries elicit 250-450 byte workgroup/host tables (4x-5x amplification). Telemetry shows sustained UDP port 137 traffic with uniform payload sizes.",
        "port": 137,
        "protocol": "UDP",
        "factor": "4x-5x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 137 -j DROP\niptables -A INPUT -p udp --dport 137 -j DROP",
        "cisco": "access-list 101 deny udp any eq 137 any\naccess-list 101 deny udp any any eq 137",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 137 0xffff flowid 1:10"
    },
    "PortMap": {
        "mitre": "T1498.002",
        "aliases": ["portmap", "portmapper", "rpcbind", "onc rpc"],
        "mechanism": "ONC RPC Portmapper / rpcbind reflection abuses UDP port 111 (RFC 1833). Spoofed ~40-byte Dump/GetPort queries reflect the full table of registered RPC services (7x-28x amplification). Telemetry demonstrates sustained UDP port 111 traffic with large or fragmented datagrams.",
        "port": 111,
        "protocol": "UDP",
        "factor": "7x-28x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 111 -j DROP\niptables -A INPUT -p udp --dport 111 -j DROP",
        "cisco": "access-list 101 deny udp any eq 111 any\naccess-list 101 deny udp any any eq 111",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 111 0xffff flowid 1:10"
    },
    "TFTP": {
        "mitre": "T1498.002",
        "aliases": ["tftp amplification", "tftp flood"],
        "mechanism": "Trivial File Transfer Protocol (TFTP) Amplification abuses unauthenticated TFTP servers on UDP port 69 (RFC 1350). Spoofed Read Request (RRQ) packets elicit sequences of 516-byte UDP data blocks (up to 60x amplification). Telemetry shows repeated uniform-size UDP bursts initiated via port 69.",
        "port": 69,
        "protocol": "UDP",
        "factor": "60x",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p udp --sport 69 -j DROP\niptables -A INPUT -p udp --dport 69 -j DROP",
        "cisco": "access-list 101 deny udp any eq 69 any\naccess-list 101 deny udp any any eq 69",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 69 0xffff flowid 1:10"
    },
    "HTTP": {
        "mitre": "T1499.002",
        "aliases": ["http flood", "hulk", "slowloris", "goldeneye", "slowhttptest"],
        "mechanism": "Layer 7 HTTP Floods abuse HTTP/1.1 or HTTP/2 over TCP ports 80/443 to exhaust web worker pools and backend databases. Includes high-rate GET/POST floods (Hulk) and low-and-slow attacks (Slowloris, Slowbody) that hold connections open indefinitely with partial headers or trickle-fed bodies.",
        "port": 80,
        "protocol": "TCP",
        "factor": "N/A",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p tcp --dport 80 -m conntrack --ctstate NEW -m limit --limit 50/s --limit-burst 100 -j ACCEPT\niptables -A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 30 -j REJECT",
        "cisco": "ip http max-connections 50\naccess-list 101 permit tcp any host <VIP> eq 80",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip dport 80 0xffff flowid 1:10"
    },
    "Brute_Force": {
        "mitre": "T1110",
        "aliases": ["brute force", "ftp-patator", "ssh-patator", "credential stuffing"],
        "mechanism": "Authentication Brute Force (MITRE T1110) repeatedly submits credential pairs against SSH (TCP/22), FTP (TCP/21), or HTTP login endpoints. Flow telemetry exhibits many short-lived bidirectional TCP sessions from a single source IP with repetitive small request/response sizes, frequent FIN/RST teardowns, and steady connection cadence.",
        "port": 22,
        "protocol": "TCP",
        "factor": "N/A",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --set\niptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --update --seconds 60 --hitcount 6 -j DROP",
        "cisco": "login block-for 120 attempts 5 within 60",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip dport 22 0xffff flowid 1:10"
    },
    "Web_Attack": {
        "mitre": "T1190",
        "aliases": ["web attack", "sqli", "xss", "sql injection"],
        "mechanism": "Web Application Attacks (MITRE T1190: SQL Injection, Cross-Site Scripting, Web Brute Force) target HTTP/HTTPS endpoints (TCP/80, 443, 8080) with crafted URI parameters or POST bodies. Telemetry shows asymmetric application payloads, elevated forward packet lengths, and repeated short flows targeting web ports.",
        "port": 443,
        "protocol": "TCP",
        "factor": "N/A",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p tcp -m multiport --dports 80,443 -m connlimit --connlimit-above 40 -j DROP",
        "cisco": "access-list 101 deny tcp host <SRC_IP> any eq 80\naccess-list 101 deny tcp host <SRC_IP> any eq 443",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip dport 443 0xffff flowid 1:10"
    },
    "Botnet": {
        "mitre": "T1071",
        "aliases": ["bot", "c2", "command and control", "botnet flood"],
        "mechanism": "Botnet C2 & Coordinated Flooding (MITRE T1071/T1498) involves compromised hosts beaconing to command-and-control servers or executing synchronized multi-source floods across a /24 or broader subnet cluster. Telemetry reveals periodic low-variance inter-arrival beacons or synchronized multi-IP attack bursts targeting the same destination port.",
        "port": 8080,
        "protocol": "TCP",
        "factor": "Distributed",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -s <SUBNET_CIDR> -j DROP",
        "cisco": "access-list 101 deny ip <SUBNET> <WILDCARD> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:10"
    },
    "DDoS": {
        "mitre": "T1498",
        "aliases": ["volumetric ddos", "webddos", "distributed denial of service", "multi-vector ddos"],
        "mechanism": "Generic Volumetric / Multi-Vector DDoS (MITRE T1498) combines high-rate packet and byte floods from distributed sources to saturate bandwidth, NIC queues, or connection state tables. Telemetry exhibits extreme PPS/BPS, high forward-to-backward packet asymmetry, and correlated subnet activity.",
        "port": 0,
        "protocol": "ANY",
        "factor": "High",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -s <SRC_IP> -j DROP",
        "cisco": "access-list 101 deny ip host <SRC_IP> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:10"
    },
    "PortScan": {
        "mitre": "T1046",
        "aliases": ["port scan", "reconnaissance", "nmap", "vertical scan", "horizontal scan"],
        "mechanism": "Port Scanning (MITRE T1046, RFC 793/768) probes sequential or randomized destination ports to enumerate listening services. Characteristics include 1-2 packet probes (fwd_pkts=1, bwd_pkts=0 or immediate RST), near-zero flow duration, zero payload, and high port diversity from a single source IP.",
        "port": 0,
        "protocol": "ANY",
        "factor": "N/A",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -p tcp --tcp-flags ALL NONE -j DROP\niptables -A INPUT -p tcp --tcp-flags ALL ALL -j DROP\niptables -A INPUT -m recent --name portscan --set\niptables -A INPUT -m recent --name portscan --rcheck --seconds 60 --hitcount 10 -j DROP",
        "cisco": "ip access-list extended RECON_BLOCK\ndeny ip host <SRC_IP> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:10"
    },
    "Zero-Day": {
        "mitre": "T1498",
        "aliases": ["zero day", "zeroday", "unknown", "anomaly", "novel"],
        "mechanism": "Zero-Day anomalous traffic represents novel or blended denial-of-service vectors deviating sharply from the benign statistical baseline (Isolation Forest outlier). Telemetry shows strong multi-feature z-score skew without matching a single known signature, requiring evidence-grounded forensic verification before permanent classification or unban.",
        "port": 0,
        "protocol": "ANY",
        "factor": "Unknown",
        "ebpf": "bpf_table_insert(blacklist_map, src_ip, ttl);",
        "iptables": "iptables -A INPUT -s <SRC_IP> -j DROP",
        "cisco": "access-list 101 deny ip host <SRC_IP> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:10"
    },
    "Benign": {
        "mitre": "NONE",
        "aliases": ["normal", "legitimate", "clean", "false positive"],
        "mechanism": "Legitimate benign network traffic conforming to IETF RFC specifications. Exhibits complete bidirectional transport handshakes (SYN, SYN-ACK, ACK and proper FIN/RST teardown), natural inter-arrival variance, balanced upload/download bytes, and absence of coordinated botnet clustering.",
        "port": 0,
        "protocol": "ANY",
        "factor": "1x",
        "ebpf": "XDP_PASS",
        "iptables": "iptables -A INPUT -s <SRC_IP> -j ACCEPT",
        "cisco": "access-list 101 permit ip host <SRC_IP> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:1"
    }
}


def _tokens(text):
    return re.findall(r"[a-z0-9]+", str(text).lower())


def _build_index():
    docs = {}
    df = {}
    for name, data in KNOWLEDGE.items():
        parts = [
            name,
            data.get("mitre", ""),
            data.get("protocol", ""),
            str(data.get("port", "")),
            " ".join(data.get("aliases", [])),
            data.get("mechanism", "")
        ]
        toks = _tokens(" ".join(parts))
        docs[name] = toks
        for tok in set(toks):
            df[tok] = df.get(tok, 0) + 1
    avg = sum(len(v) for v in docs.values()) / max(len(docs), 1)
    return docs, df, avg


_DOCS, _DF, _AVG = _build_index()


def _bm25(query):
    qtoks = _tokens(query)
    if not qtoks:
        return "Zero-Day", 0.0
    total = len(_DOCS)
    best = ("Zero-Day", 0.0)
    k1 = 1.5
    b = 0.75
    for name, toks in _DOCS.items():
        if not toks:
            continue
        score = 0.0
        dl = len(toks)
        counts = {}
        for t in toks:
            counts[t] = counts.get(t, 0) + 1
        for qt in qtoks:
            tf = counts.get(qt, 0)
            if tf == 0:
                continue
            df = _DF.get(qt, 0)
            idf = math.log(1.0 + (total - df + 0.5) / (df + 0.5))
            num = tf * (k1 + 1.0)
            den = tf + k1 * (1.0 - b + b * (dl / max(_AVG, 1.0)))
            score += idf * (num / den)
        if score > best[1]:
            best = (name, score)
    return best


def _resolve_entry(attack):
    key = str(attack or "").strip()
    if key in KNOWLEDGE:
        return key, KNOWLEDGE[key]

    clean = key.lower().replace(" ", "").replace("_", "").replace("-", "")
    for name, data in KNOWLEDGE.items():
        cname = name.lower().replace(" ", "").replace("_", "").replace("-", "")
        if cname == clean:
            return name, data
        for alias in data.get("aliases", []):
            calias = alias.lower().replace(" ", "").replace("_", "").replace("-", "")
            if calias == clean:
                return name, data

    port_match = re.search(r'\b(\d{1,5})\b', key)
    if port_match:
        port = int(port_match.group(1))
        if port > 0 and port != 80:
            for name, data in KNOWLEDGE.items():
                if data.get("port") == port:
                    return name, data

    name, score = _bm25(key)
    if score > 0.0:
        return name, KNOWLEDGE[name]

    return "Zero-Day", KNOWLEDGE["Zero-Day"]


def lookup_mechanism(attack, *extra):
    query = f"{attack} {' '.join(str(x) for x in extra)}".strip()
    name, entry = _resolve_entry(query)
    payload = dict(entry)
    payload["label"] = name
    return json.dumps(payload)


def lookup_mitigation(attack, device="ebpf"):
    name, entry = _resolve_entry(attack)
    dev = str(device).lower()
    if dev in entry:
        return entry[dev]
    return entry.get("ebpf", "")


def lookup_description(attack, *extra):
    query = f"{attack} {' '.join(str(x) for x in extra)}".strip()
    name, entry = _resolve_entry(query)
    mitre = entry.get("mitre", "")
    tag = f"[{name} | {mitre}]" if mitre and mitre != "NONE" else f"[{name}]"
    return f"{tag} {entry.get('mechanism', '')}"
