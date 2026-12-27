import json
import math
import re


KNOWLEDGE = {
    "SYN": {
        "mitre": "T1499.001",
        "sources": ["RFC 9293 (RFC 793)", "MITRE ATT&CK T1499.001"],
        "aliases": ["syn flood", "tcp syn", "half-open"],
        "mechanism": "TCP SYN flood targets the stateful 3-way handshake defined in RFC 9293 (RFC 793). The attacker sends rapid TCP SYN packets with spoofed source IP addresses or ignores server replies. For each SYN, the victim allocates a TCB in SYN_RECV state and replies with SYN-ACK, exhausting tcp_max_syn_backlog when no final ACK arrives. Flow telemetry shows a high SYN-to-ACK ratio, small 40-60 byte packets without payload, randomized ephemeral source ports, and sub-millisecond IAT.",
        "port": 80,
        "protocol": "TCP",
        "factor": "N/A",
        "ebpf": '{"proto": "TCP", "dport": 80, "tcp_mask": 18, "tcp_val": 2, "len_max": 74}',
        "iptables": "iptables -A INPUT -p tcp --syn --dport 80 -m limit --limit 20/s --limit-burst 50 -j ACCEPT\niptables -A INPUT -p tcp --syn --dport 80 -j DROP",
        "cisco": "ip tcp intercept list 100\nip tcp intercept max-incomplete high 1000 low 800\nip tcp intercept connection-timeout 30",
        "tc": "tc qdisc add dev eth0 root handle 1: htb default 10\ntc class add dev eth0 parent 1: classid 1:10 htb rate 50mbit ceil 100mbit"
    },
    "UDP": {
        "mitre": "T1498.001",
        "sources": ["RFC 768", "MITRE ATT&CK T1498.001"],
        "aliases": ["udp flood", "drdos_udp", "volumetric udp"],
        "mechanism": "Volumetric UDP flood abuses the connectionless design of UDP (RFC 768) by sending high-rate datagrams to targeted or randomized ports (1024-65535). Without handshaking or congestion control, the victim OS checks listening sockets and emits ICMP port unreachable replies, saturating softirqs, sk_buff buffers, and link bandwidth. Telemetry shows high PPS and BPS, zero TCP flags, and low arrival jitter.",
        "port": 80,
        "protocol": "UDP",
        "factor": "1x",
        "ebpf": '{"proto": "UDP", "dport": 80, "len_min": 64}',
        "iptables": "iptables -A INPUT -p udp -m limit --limit 100/s --limit-burst 200 -j ACCEPT\niptables -A INPUT -p udp -j DROP",
        "cisco": "access-list 101 deny udp any any eq 80\nrate-limit input 10000000 10000 20000 conform-action transmit exceed-action drop",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip protocol 17 0xff flowid 1:10"
    },
    "UDP-Lag": {
        "mitre": "T1498.001",
        "sources": ["RFC 768", "RFC 791", "MITRE ATT&CK T1498.001"],
        "aliases": ["udplag", "udp lag"],
        "mechanism": "UDP-Lag floods target real-time UDP services such as gaming, VoIP, and streaming with pulsed bursts of large datagrams near MTU, often triggering IP fragmentation (RFC 791). Alternating high-rate micro-bursts with short pauses induces queue delay and packet loss. Telemetry shows high IAT standard deviation and packet lengths around 1400-1500 bytes.",
        "port": 80,
        "protocol": "UDP",
        "factor": "1x",
        "ebpf": '{"proto": "UDP", "len_min": 1400, "len_max": 65535}',
        "iptables": "iptables -A INPUT -p udp -m length --length 1400:65535 -j DROP",
        "cisco": "access-list 101 deny udp any any range 1024 65535\nrate-limit input 5000000 5000 10000 conform-action transmit exceed-action drop",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip protocol 17 0xff match u16 0x0578 0xffff at 2 flowid 1:10"
    },
    "ICMP": {
        "mitre": "T1498.001",
        "sources": ["RFC 792", "MITRE ATT&CK T1498.001"],
        "aliases": ["icmp flood", "smurf"],
        "mechanism": "ICMP echo flood saturates network links and host CPU with high-rate ICMP echo request packets (RFC 792, type 8 code 0). Processing each request and generating echo replies (type 0 code 0) exhausts interrupt capacity and NIC ring buffers. Telemetry shows high PPS on protocol 1 with uniform packet sizes.",
        "port": 0,
        "protocol": "ICMP",
        "factor": "1x",
        "ebpf": '{"proto": "ICMP", "len_min": 64}',
        "iptables": "iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 1/s -j ACCEPT\niptables -A INPUT -p icmp --icmp-type echo-request -j DROP",
        "cisco": "access-list 101 deny icmp any any echo\naccess-list 101 permit icmp any any echo-reply",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip protocol 1 0xff flowid 1:10"
    },
    "DNS": {
        "mitre": "T1498.002",
        "sources": ["RFC 1035", "RFC 6891", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["drdos_dns", "dns amplification", "edns0"],
        "mechanism": "DNS reflection amplification exploits open recursive resolvers (RFC 1035, EDNS0 RFC 6891). Spoofed 40-60 byte ANY, TXT, or DNSSEC queries elicit multi-kilobyte responses toward the victim with a bandwidth amplification factor of 28x-54x (CISA TA14-017A). Telemetry shows heavy UDP port 53 traffic, MTU-sized responses, and strong byte asymmetry.",
        "port": 53,
        "protocol": "UDP",
        "factor": "28x-54x",
        "ebpf": '{"proto": "UDP", "sport": 53, "len_min": 512}',
        "iptables": "iptables -A INPUT -p udp --sport 53 -m length --length 512:65535 -j DROP\niptables -A INPUT -p udp --dport 53 -m string --hex-string '|0000ff0001|' --algo bm -j DROP",
        "cisco": "access-list 101 deny udp any eq 53 any\nrate-limit input 2000000 5000 10000 conform-action transmit exceed-action drop",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 53 0xffff flowid 1:10"
    },
    "NTP": {
        "mitre": "T1498.002",
        "sources": ["RFC 5905", "CVE-2013-5211", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["drdos_ntp", "ntp amplification", "monlist"],
        "mechanism": "NTP reflection amplification exploits NTP daemons (RFC 5905) exposing the mode 7 monlist diagnostic command (CVE-2013-5211). A spoofed 8-48 byte query triggers up to 100 consecutive 440-482 byte UDP packets per reflector, reaching a bandwidth amplification factor of 556.9x (CISA TA14-017A). Telemetry shows concentrated UDP port 123 bursts with ~468 byte payloads.",
        "port": 123,
        "protocol": "UDP",
        "factor": "556.9x",
        "ebpf": '{"proto": "UDP", "sport": 123, "len_min": 400}',
        "iptables": "iptables -A INPUT -p udp --sport 123 -m length --length 400:65535 -j DROP\niptables -A INPUT -p udp --dport 123 -m string --hex-string '|1700032a|' --algo bm -j DROP",
        "cisco": "access-list 101 deny udp any eq 123 any\nntp disable",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 123 0xffff flowid 1:10"
    },
    "SNMP": {
        "mitre": "T1498.002",
        "sources": ["RFC 1157", "RFC 3416", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["drdos_snmp", "snmp reflection", "getbulk"],
        "mechanism": "SNMP reflection amplification abuses exposed SNMPv2 agents (RFC 1157, RFC 3416) on UDP port 161 using default community strings such as 'public'. Spoofed GetBulkRequest queries return large MIB responses with a bandwidth amplification factor of 6.3x (CISA TA14-017A). Telemetry shows sustained UDP port 161 traffic with elevated payload sizes.",
        "port": 161,
        "protocol": "UDP",
        "factor": "6.3x",
        "ebpf": '{"proto": "UDP", "sport": 161, "len_min": 256}',
        "iptables": "iptables -A INPUT -p udp --sport 161 -j DROP\niptables -A INPUT -p udp --dport 161 -m string --string 'public' --algo bm -j DROP",
        "cisco": "no snmp-server community public RO\naccess-list 101 deny udp any eq 161 any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 161 0xffff flowid 1:10"
    },
    "SSDP": {
        "mitre": "T1498.002",
        "sources": ["UPnP Device Architecture 1.0", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["drdos_ssdp", "upnp", "m-search"],
        "mechanism": "SSDP reflection amplification exploits UPnP devices listening on UDP port 1900. Forged M-SEARCH discovery queries ('ssdp:all') trigger verbose HTTP-style XML responses with a bandwidth amplification factor of 30.8x (CISA TA14-017A). Telemetry shows volumetric UDP port 1900 streams carrying HTTP/1.1 200 OK and LOCATION headers.",
        "port": 1900,
        "protocol": "UDP",
        "factor": "30.8x",
        "ebpf": '{"proto": "UDP", "sport": 1900, "len_min": 256}',
        "iptables": "iptables -A INPUT -p udp --sport 1900 -j DROP\niptables -A INPUT -p udp --dport 1900 -j DROP",
        "cisco": "access-list 101 deny udp any eq 1900 any\naccess-list 101 deny udp any any eq 1900",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 1900 0xffff flowid 1:10"
    },
    "LDAP": {
        "mitre": "T1498.002",
        "sources": ["RFC 1798", "RFC 4511", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["drdos_ldap", "cldap", "ldap amplification"],
        "mechanism": "CLDAP reflection amplification abuses connectionless LDAP services on UDP port 389 (RFC 1798, directory schema RFC 4511). Small ~60 byte rootDSE search queries reflect multi-kilobyte directory responses with a bandwidth amplification factor of 46x-55x. Telemetry shows concentrated UDP port 389 flows with 1200-1400 byte average packet sizes.",
        "port": 389,
        "protocol": "UDP",
        "factor": "46x-55x",
        "ebpf": '{"proto": "UDP", "sport": 389, "len_min": 512}',
        "iptables": "iptables -A INPUT -p udp --sport 389 -j DROP\niptables -A INPUT -p udp --dport 389 -j DROP",
        "cisco": "access-list 101 deny udp any eq 389 any\naccess-list 101 deny udp any any eq 389",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 389 0xffff flowid 1:10"
    },
    "MSSQL": {
        "mitre": "T1498.002",
        "sources": ["MS-SQLR Protocol Spec", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["drdos_mssql", "mc-sqlr", "sql browser"],
        "mechanism": "Microsoft SQL Server Resolution Protocol (MC-SQLR) amplification abuses SQL Server Browser on UDP port 1434. A 1-byte opcode 0x02 probe reflects semicolon-delimited instance metadata with roughly 25x amplification. Telemetry shows volumetric UDP port 1434 flows directed at victim ports.",
        "port": 1434,
        "protocol": "UDP",
        "factor": "25x",
        "ebpf": '{"proto": "UDP", "sport": 1434, "len_min": 128}',
        "iptables": "iptables -A INPUT -p udp --sport 1434 -j DROP\niptables -A INPUT -p udp --dport 1434 -j DROP",
        "cisco": "access-list 101 deny udp any eq 1434 any\naccess-list 101 deny udp any any eq 1434",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 1434 0xffff flowid 1:10"
    },
    "NetBIOS": {
        "mitre": "T1498.002",
        "sources": ["RFC 1002", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["drdos_netbios", "nbns"],
        "mechanism": "NetBIOS name service reflection exploits UDP port 137 (RFC 1002). Forged 50-byte wildcard node status queries elicit host and workgroup tables with a bandwidth amplification factor of 3.8x (CISA TA14-017A). Telemetry shows sustained UDP port 137 flows with uniform payload sizes.",
        "port": 137,
        "protocol": "UDP",
        "factor": "3.8x",
        "ebpf": '{"proto": "UDP", "sport": 137, "len_min": 128}',
        "iptables": "iptables -A INPUT -p udp --sport 137 -j DROP\niptables -A INPUT -p udp --dport 137 -j DROP",
        "cisco": "access-list 101 deny udp any eq 137 any\naccess-list 101 deny udp any any eq 137",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 137 0xffff flowid 1:10"
    },
    "PortMap": {
        "mitre": "T1498.002",
        "sources": ["RFC 1833", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["portmap", "portmapper", "rpcbind", "onc rpc"],
        "mechanism": "ONC RPC portmapper reflection abuses rpcbind on UDP port 111 (RFC 1833). Spoofed ~40 byte dump or getport queries reflect the registered RPC service table with 7x-28x amplification (CISA TA14-017A). Telemetry shows sustained UDP port 111 traffic with elevated or fragmented datagrams.",
        "port": 111,
        "protocol": "UDP",
        "factor": "7x-28x",
        "ebpf": '{"proto": "UDP", "sport": 111, "len_min": 128}',
        "iptables": "iptables -A INPUT -p udp --sport 111 -j DROP\niptables -A INPUT -p udp --dport 111 -j DROP",
        "cisco": "access-list 101 deny udp any eq 111 any\naccess-list 101 deny udp any any eq 111",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 111 0xffff flowid 1:10"
    },
    "TFTP": {
        "mitre": "T1498.002",
        "sources": ["RFC 1350", "CISA TA14-017A", "MITRE ATT&CK T1498.002"],
        "aliases": ["tftp amplification", "tftp flood"],
        "mechanism": "TFTP reflection amplification abuses unauthenticated TFTP servers on UDP port 69 (RFC 1350). Spoofed read requests elicit repeated 516-byte UDP data blocks with up to 60x amplification. Telemetry shows uniform-size UDP bursts associated with port 69.",
        "port": 69,
        "protocol": "UDP",
        "factor": "60x",
        "ebpf": '{"proto": "UDP", "sport": 69, "len_min": 256}',
        "iptables": "iptables -A INPUT -p udp --sport 69 -j DROP\niptables -A INPUT -p udp --dport 69 -j DROP",
        "cisco": "access-list 101 deny udp any eq 69 any\naccess-list 101 deny udp any any eq 69",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip sport 69 0xffff flowid 1:10"
    },
    "HTTP": {
        "mitre": "T1499.002",
        "sources": ["RFC 9110", "MITRE ATT&CK T1499.002"],
        "aliases": ["http flood", "hulk", "slowloris", "goldeneye", "slowhttptest"],
        "mechanism": "Application-layer HTTP floods abuse HTTP/1.1 or HTTP/2 (RFC 9110) over TCP ports 80 and 443 to exhaust web worker pools and backend databases. Variants include high-rate GET/POST floods and low-and-slow attacks that hold sockets open with partial headers.",
        "port": 80,
        "protocol": "TCP",
        "factor": "N/A",
        "ebpf": "enforcer.block_ip(src_ip)  # updates XDP blacklist_map via bpf_map_update_elem",
        "iptables": "iptables -A INPUT -p tcp --dport 80 -m conntrack --ctstate NEW -m limit --limit 50/s --limit-burst 100 -j ACCEPT\niptables -A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 30 -j REJECT",
        "cisco": "ip http max-connections 50\naccess-list 101 permit tcp any host <VIP> eq 80",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip dport 80 0xffff flowid 1:10"
    },
    "Brute_Force": {
        "mitre": "T1110",
        "sources": ["MITRE ATT&CK T1110"],
        "aliases": ["brute force", "ftp-patator", "ssh-patator", "credential stuffing"],
        "mechanism": "Authentication brute force repeatedly submits credential guesses against SSH (TCP/22), FTP (TCP/21), or web login endpoints. Telemetry shows many short bidirectional TCP sessions from one source IP with small repetitive request/response payloads and frequent FIN/RST teardowns.",
        "port": 22,
        "protocol": "TCP",
        "factor": "N/A",
        "ebpf": "enforcer.block_ip(src_ip)  # updates XDP blacklist_map (port 22 rule_map blocked by policy)",
        "iptables": "iptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --set\niptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --update --seconds 60 --hitcount 6 -j DROP",
        "cisco": "login block-for 120 attempts 5 within 60",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip dport 22 0xffff flowid 1:10"
    },
    "Web_Attack": {
        "mitre": "T1190",
        "sources": ["MITRE ATT&CK T1190", "OWASP Top 10"],
        "aliases": ["web attack", "sqli", "xss", "sql injection"],
        "mechanism": "Web application attacks such as SQL injection and XSS target HTTP/HTTPS endpoints (TCP/80, 443, 8080) with crafted URI parameters or POST bodies. Telemetry shows asymmetric application payloads, elevated forward packet sizes, and repeated short flows to web ports.",
        "port": 443,
        "protocol": "TCP",
        "factor": "N/A",
        "ebpf": "enforcer.block_ip(src_ip)  # updates XDP blacklist_map via bpf_map_update_elem",
        "iptables": "iptables -A INPUT -p tcp -m multiport --dports 80,443 -m connlimit --connlimit-above 40 -j DROP",
        "cisco": "access-list 101 deny tcp host <SRC_IP> any eq 80\naccess-list 101 deny tcp host <SRC_IP> any eq 443",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip dport 443 0xffff flowid 1:10"
    },
    "Botnet": {
        "mitre": "T1071",
        "sources": ["MITRE ATT&CK T1071", "MITRE ATT&CK T1498"],
        "aliases": ["bot", "c2", "command and control", "botnet flood"],
        "mechanism": "Botnet C2 and coordinated flooding involve compromised hosts beaconing to command-and-control servers or executing synchronized multi-source floods across a /24 or broader subnet. Telemetry shows periodic low-variance IAT beacons or correlated multi-IP bursts targeting the same destination port.",
        "port": 8080,
        "protocol": "TCP",
        "factor": "Distributed",
        "ebpf": "enforcer.block_ip(src_ip)  # updates XDP blacklist_map across correlated /24 peers",
        "iptables": "iptables -A INPUT -s <SUBNET_CIDR> -j DROP",
        "cisco": "access-list 101 deny ip <SUBNET> <WILDCARD> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:10"
    },
    "DDoS": {
        "mitre": "T1498",
        "sources": ["MITRE ATT&CK T1498"],
        "aliases": ["volumetric ddos", "webddos", "distributed denial of service", "multi-vector ddos"],
        "mechanism": "Generic volumetric or multi-vector DDoS combines high-rate packet and byte floods from distributed sources to saturate bandwidth, NIC queues, or connection state tables. Telemetry shows extreme PPS and BPS, forward-to-backward packet asymmetry, and correlated subnet activity.",
        "port": 0,
        "protocol": "ANY",
        "factor": "High",
        "ebpf": "enforcer.block_ip(src_ip)  # updates XDP blacklist_map + optional cfg_map rate guard",
        "iptables": "iptables -A INPUT -s <SRC_IP> -j DROP",
        "cisco": "access-list 101 deny ip host <SRC_IP> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:10"
    },
    "PortScan": {
        "mitre": "T1046",
        "sources": ["RFC 9293", "RFC 768", "MITRE ATT&CK T1046"],
        "aliases": ["port scan", "reconnaissance", "nmap", "vertical scan", "horizontal scan"],
        "mechanism": "Port scanning probes sequential or randomized destination ports to enumerate listening services. Telemetry shows 1-2 packet probes with zero backward packets or immediate RST replies, near-zero flow duration, zero payload, and high port diversity from one source IP.",
        "port": 0,
        "protocol": "ANY",
        "factor": "N/A",
        "ebpf": "enforcer.block_ip(src_ip)  # updates XDP blacklist_map via bpf_map_update_elem",
        "iptables": "iptables -A INPUT -p tcp --tcp-flags ALL NONE -j DROP\niptables -A INPUT -p tcp --tcp-flags ALL ALL -j DROP\niptables -A INPUT -m recent --name portscan --set\niptables -A INPUT -m recent --name portscan --rcheck --seconds 60 --hitcount 10 -j DROP",
        "cisco": "ip access-list extended RECON_BLOCK\ndeny ip host <SRC_IP> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:10"
    },
    "Zero-Day": {
        "mitre": "T1498",
        "sources": ["MITRE ATT&CK T1498"],
        "aliases": ["zero day", "zeroday", "unknown", "anomaly", "novel"],
        "mechanism": "Zero-day anomalous traffic represents novel or blended denial-of-service vectors deviating sharply from the benign baseline (Isolation Forest outlier). Telemetry shows strong multi-feature z-score skew without matching a known signature, requiring evidence-grounded verification before classification or unban.",
        "port": 0,
        "protocol": "ANY",
        "factor": "Unknown",
        "ebpf": "enforcer.block_ip(src_ip)  # updates XDP blacklist_map pending forensic verification",
        "iptables": "iptables -A INPUT -s <SRC_IP> -j DROP",
        "cisco": "access-list 101 deny ip host <SRC_IP> any",
        "tc": "tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip src <SRC_IP> flowid 1:10"
    },
    "Benign": {
        "mitre": "NONE",
        "sources": ["RFC 9293", "RFC 768"],
        "aliases": ["normal", "legitimate", "clean", "false positive"],
        "mechanism": "Legitimate benign traffic conforming to IETF RFC specifications. Telemetry shows complete bidirectional transport handshakes (SYN, SYN-ACK, ACK and normal FIN/RST teardown), natural IAT variance, balanced upload/download bytes, and no coordinated botnet clustering.",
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
            " ".join(data.get("sources", [])),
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
    srcs = ", ".join(entry.get("sources", []))
    tag = f"[{name} | {mitre} | {srcs}]" if mitre and mitre != "NONE" else f"[{name}]"
    return f"{tag} {entry.get('mechanism', '')}"
