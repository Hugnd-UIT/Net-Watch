<a name="readme-top"></a>

<div align="center">

# ML-DDoS

**Autonomous DDoS detection, kernel-level mitigation, and LLM-assisted forensic verification.**

An end-to-end network intrusion defense architecture coupling in-driver eBPF/XDP packet filtering with dual-model traffic classification (XGBoost + Isolation Forest) and an asynchronous ReAct agent for forensic analysis, attack attribution, and automated false-positive remediation.

<br />

[![Kernel](https://img.shields.io/badge/Kernel-5.15%2B_%7C_WSL2-161b22?style=flat-square&logo=linux&logoColor=white)](https://kernel.org)
[![Data Plane](https://img.shields.io/badge/Data_Plane-eBPF_%2F_XDP-161b22?style=flat-square)](prevent/xdp.c)
[![Inference](https://img.shields.io/badge/Inference-XGBoost_%2B_Isolation_Forest-161b22?style=flat-square)](models/)
[![Forensics](https://img.shields.io/badge/Forensics-ReAct_LLM_%2B_RAG-161b22?style=flat-square)](agent/)
[![License: CC BY-NC 4.0](https://img.shields.io/badge/License-CC_BY--NC_4.0-161b22?style=flat-square)](LICENSE)

<br />

[Overview](#overview) &nbsp;•&nbsp;
[Architecture](#architecture) &nbsp;•&nbsp;
[Pipeline Mechanics](#pipeline-mechanics) &nbsp;•&nbsp;
[Threat Model](#threat-model--attack-coverage) &nbsp;•&nbsp;
[Repository Layout](#repository-layout) &nbsp;•&nbsp;
[Quick Start](#quick-start) &nbsp;•&nbsp;
[License](#license)

</div>

---

```text
┌── ML-DDoS ─────────────────────────────────────────────────────────────────────────────┐
│  Autonomous In-Kernel Defense & Cognitive LLM Forensics Engine                         │
├────────────────────────────────────────────────────────────────────────────────────────┤
│  Data Plane       : eBPF/XDP Hook               │ VLAN + IP/Multi-Tuple Drop (< 1 μs)  │
│  Flow Telemetry   : NFStream Bidirectional      │ 26 statistical flow metrics          │
│  Inference Engine : Dual ML + TreeSHAP + Z-Score│ XGBoost (18 classes) + IsoForest     │
│  Control Plane    : BPF Map + SQLite IPC Queue  │ Progressive ban + <1ms XDP rules     │
│  Forensics Plane  : SafeGuard ReAct + BM25 RAG  │ Confidence/Invariant Gate + Distill  │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Overview

### The Problem

Volumetric denial-of-service (DDoS) attacks overwhelm conventional host-based firewall frameworks (`iptables`, `nftables`, raw sockets) through resource exhaustion at the operating system boundary. When incoming packet rates reach millions of packets per second (Mpps), the operating system suffers severe bottlenecks:

* **Softirq Contention:** High-rate packet arrivals trigger relentless software interrupts (`NET_RX_SOFTIRQ`), consuming entire CPU cores purely for interrupt handling.
* **Socket Buffer Allocation:** The kernel allocates a `sk_buff` metadata structure for every ingested packet before evaluating user-space or netfilter rules, rapidly exhausting slab memory caches.
* **Context Switching:** Passing high-volume traffic across the kernel-user boundary for statistical inspection saturates host memory buses and introduces latency spikes.

Under saturation, the host crashes or drops legitimate traffic before detection heuristics can even execute.

### Architectural Solution

**ML-DDoS** decouples packet mitigation from compute-intensive traffic classification and forensic reasoning across four specialized planes:

* **Data Plane (Kernel Space):** Ingress packets encounter an **eBPF/XDP** hook ([`prevent/xdp.c`](prevent/xdp.c)) directly in the network driver with VLAN `802.1Q` parsing, per-CPU telemetry (`stats_map`), LPM whitelist, LRU IP blacklist, and a pre-compiled 32-slot **parameterized multi-tuple `rule_map`** for sub-millisecond hot-loaded rules without C recompilation.
* **Detection Plane (User Space):** Allowed packets pass to **NFStream** (or offline [`detect/replay.py`](detect/replay.py) with in-RAM `MockXDP`) which aggregates 5-tuple flows into **26 statistical features**. Dual ML runs **XGBoost** (18 classes: `Benign` + 17 attacks, exporting confidence, entropy, top-3 predictions, and exact **TreeSHAP** attributions) + **Isolation Forest** (Zero-Day drift) + **DrLLM Z-Score** deviations from [`models/stats.pkl`](models/stats.pkl).
* **Control Plane (System Space):** [`prevent/enforcer.py`](prevent/enforcer.py) synchronizes progressive IP bans (`5m` → `1h` → `24h`), validates dynamic XDP rules via [`prevent/policy.py`](prevent/policy.py) (<1 ms), drains cross-process SQLite IPC actions (`unban`, `extend`, `add_rule`, `del_rule`), and syncs real kernel drop counters to SQLite WAL.
* **Forensics & Continual Distillation Plane (Cognitive Space):** [`agent/engine.py`](agent/engine.py) runs an evidence-grounded ReAct audit with anti-injection delimiters, strict JSON + self-correction, and **18-class BM25 RAG** ([`tools/rag.py`](tools/rag.py)). Every override passes a deterministic **Safety Gate** ([`agent/guardrails.py`](agent/guardrails.py)) enforcing confidence-band locks, L4/flood invariants, and quote faithfulness (`Harm ≈ 0%`), while behavioral coarse clustering + a token bucket ([`ui/dashboard.py`](ui/dashboard.py)) prevent token-exhaustion DoS. Verified low-harm verdicts feed **Harm-Guarded Continual Distillation** ([`src/distill.py`](src/distill.py)) with stratified anchor replay and shadow-validation auto-rollback.

---

## Architecture

The following diagram illustrates the closed-loop relationship between the low-latency fast path, user-space detection, dynamic kernel enforcement, and cognitive forensic remediation:

```mermaid
flowchart TD
    subgraph KERNEL["1. DATA PLANE (Kernel Space — eBPF / XDP)"]
        direction TB
        NIC["Physical / Virtual NIC Inbound"] --> XDP["XDP Driver Hook (prevent/xdp.c)"]
        XDP --> WL{"LPM Trie Lookup\n(whitelist_map)"}
        WL -- "Match" --> PASS["XDP_PASS → Linux Network Stack"]
        WL -- "Miss" --> BL{"LRU Hash Lookup\n(blacklist_map)"}
        BL -- "Match" --> DROP["XDP_DROP (< 1 μs fast-path drop)"]
        BL -- "Miss" --> PASS
    end

    subgraph DETECTION["2. DETECTION PLANE (User Space)"]
        direction TB
        PASS --> NFSTREAM["NFStream Flow Collector\n(Bidirectional Micro-Flows)"]
        NFSTREAM --> EXTRACT["Feature Extractor\n(21 Statistical Flow Metrics)"]
        EXTRACT --> DUAL_ML{"Dual-Model Inference"}
        DUAL_ML -->|Supervised| XGB["XGBoost Multi-Class\n(17 Attack Categories)"]
        DUAL_ML -->|Unsupervised| ISO["Isolation Forest\n(Novelty / Zero-Day Drift)"]
    end

    subgraph CONTROL["3. CONTROL PLANE (Enforcement Engine)"]
        direction TB
        XGB & ISO --> ENFORCER["Enforcer Pipeline (prevent/enforcer.py)"]
        ENFORCER --> BPF_SYNC["bpf_map_update_elem()\n(Active IP Blacklist)"]
        ENFORCER --> DB_SYNC[("SQLite WAL (logs/alerts.db)\n+ Stream (logs/alerts.log)")]
    end

    subgraph FORENSICS["4. FORENSICS PLANE (Cognitive Reasoning)"]
        direction TB
        DB_SYNC --> QUEUE["Alert Ingestion Stream"]
        QUEUE --> CLUSTER{"Signature Clustering\nProto : Port : Size : Reason"}
        CLUSTER -- "Hit (Within TTL)" --> CACHED["Inherit Cached Assessment"]
        CLUSTER -- "Miss (Novel Vector)" --> AGENT["ReAct Forensic Agent (agent/engine.py)"]
        
        AGENT <--> TOOLS["Forensic Tool Invocations\n├─ read_flow (telemetry)\n├─ search_subnet (correlation)\n└─ lookup_mechanism (RFC RAG)"]
        AGENT --> VERDICT{"Forensic Verdict"}
        VERDICT -- "Confirmed Attack" --> LOG_AUDIT["Persist Structured Audit Record"]
        VERDICT -- "False Positive" --> REMEDIATE["execute_unban() → Evict from BPF Map"]
    end

    BPF_SYNC -.->|Synchronous Ban| BL
    REMEDIATE -.->|Autonomous Unban| BL
    LOG_AUDIT --> SOC["SOC Console Dashboard (:8080)"]
```

---

## Pipeline Mechanics

### 1. In-Kernel Packet Filtering (eBPF / XDP)

Mitigation is performed at the earliest possible interception point in the Linux kernel via [`prevent/xdp.c`](prevent/xdp.c):

* **Whitelist Evaluation:** Queries an in-kernel Longest Prefix Match (LPM) Trie (`whitelist_map`) to safeguard loopback, trusted gateways, DNS resolvers, and internal subnets.
* **Blacklist Lookup:** Evaluates an LRU Hash Table (`blacklist_map`). If the source IPv4 address matches an active entry, the program immediately returns `XDP_DROP`.
* **Zero Allocation Overhead:** In-driver execution ensures dropping occurs before packet memory allocation (`sk_buff`), allowing line-rate filtering without host CPU saturation.

### 2. Dual-Model Machine Learning Engine

Rather than relying on brittle static threshold rules, [`detect/gatekeeper.py`](detect/gatekeeper.py) evaluates flows using two complementary statistical learning models:

* **Supervised Classification (XGBoost):** Evaluates 26 flow metrics (packet size distributions, inter-arrival time variance, TCP flag ratios, bidirectional throughput, destination port) against 18 classes (`Benign` + 17 DDoS vectors), outputting class probabilities, Shannon entropy, and exact TreeSHAP attributions.
* **Unsupervised Anomaly Detection (Isolation Forest):** Identifies novel volumetric and structural distribution shifts without requiring a pre-existing label, isolating zero-day attack patterns alongside DrLLM baseline Z-scores.

```text
Flow Metrics (26) ──► ┌────────────────────────┐ ──► 18 Classes + Conf/Entropy + TreeSHAP
                      │  XGBoost Classifier     │
                      └────────────────────────┘
                  ──► ┌────────────────────────┐ ──► Outlier / Zero-Day + DrLLM Z-Scores
                      │  Isolation Forest       │
                      └────────────────────────┘
```

### 3. Signature Clustering & LLM Cost Reduction

High-rate DDoS floods can emit tens of thousands of alerts per second. Passing every alert to a large language model would exhaust token budgets, saturate API rate limits, and introduce severe cost overhead. 

ML-DDoS implements dynamic signature clustering to compress redundant alert volumes:

$$\text{Cluster Key} = \text{Protocol} \;:\; \text{Port} \;:\; \left\lfloor\frac{\text{PacketSize}}{50}\right\rfloor \;:\; \text{Reason}$$

* **Cluster Miss:** The first alert exhibiting an unseen signature triggers a full ReAct multi-step forensic investigation.
* **Cluster Hit:** Subsequent alerts matching an active cluster key inherit the cached verdict (TTL: 10 minutes), cutting external API calls by **> 80%** while preserving continuous kernel-level enforcement.

### 4. Autonomous Cognitive Forensics & Remediation

The ReAct forensic investigator ([`agent/engine.py`](agent/engine.py)) operates as an automated tier-2 security analyst:

* **Multi-Step Tool Orchestration:** Inspects historical packet timings ([`tools/read.py`](tools/read.py)), analyzes subnet attack clustering ([`tools/search.py`](tools/search.py)), and verifies protocol amplification mechanics against official RFC documentation ([`tools/rag.py`](tools/rag.py)).
* **Automated False-Positive Reversal:** If flow analysis indicates standard bidirectional TCP handshakes, legitimate service traffic, or benign monitoring behavior, the agent invokes [`execute_unban()`](tools/execute.py) to evict the source IP from the BPF blacklist map without operator intervention.

---

## Threat Model & Attack Coverage

The dual-ML classification engine is trained to identify and mitigate 17 distinct denial-of-service vectors:

| Attack Vector | Layer | Target Protocol / Port | Exploitation Mechanism | Primary Detection Feature |
| :--- | :---: | :---: | :--- | :--- |
| **SYN Flood** | L4 | TCP / Any | Incomplete three-way handshake; state exhaustion | High SYN ratio, 0 ACK packets |
| **UDP Flood** | L4 | UDP / Random | Saturated bandwidth via non-connection socket flood | High packet rate, short durations |
| **DNS Amplification** | L7 | UDP / 53 | EDNS0 queries with spoofed victim source IP | Extreme downstream byte asymmetry |
| **NTP Amplification** | L7 | UDP / 123 | `monlist` command reflection generating 500x payload | Uniform packet size, high byte-to-packet ratio |
| **SNMP Reflection** | L7 | UDP / 161 | Bulk `GetNextRequest` queries reflecting large replies | UDP port 161 burst rate, asymmetric bytes |
| **SSDP Reflection** | L7 | UDP / 1900 | Universal Plug and Play M-SEARCH reflection | Unsolicited multicast responses |
| **MSSQL Reflection** | L7 | UDP / 1434 | SQL Server Resolution Protocol (MC-SQLR) reflection | Static request-to-response amplification |
| **LDAP Amplification** | L7 | UDP / 389 | CLDAP search requests reflecting large directory responses | Large downstream UDP datagrams |
| **NetBIOS Flood** | L7 | UDP / 137 | Name service query reflection | High-frequency NetBIOS-NS requests |
| **TFTP Flood** | L7 | UDP / 69 | Rapid read/write request flooding | High rate of small UDP datagrams to port 69 |
| **PortScan** | L4 | TCP/UDP Multiple | Reconnaissance scanning across sequential target ports | Single source IP, low packets-per-flow, high port diversity |
| **PortMap** | L7 | TCP/UDP / 111 | RPC endpoint mapping query reflection | Port 111 amplification traffic |
| **UDP-Lag** | L4 | UDP / Gaming | Pulsed micro-bursts intended to induce packet delay | High variance in inter-arrival times (IAT) |
| **Botnet C2 Flood** | L4/L7 | Mixed | Coordinated multi-node distributed attack | Subnet clustering, synchronized intervals |
| **Brute Force** | L7 | TCP / 21, 22, 80 | High-frequency authentication attempt sequences | Repeated connection resets, short flow lifetimes |
| **Web Attack** | L7 | TCP / 80, 443 | HTTP GET flood, Slowloris, URI traversal floods | Asymmetric HTTP request frequency |
| **Volumetric DDoS** | L3/L4 | Mixed | Combined volumetric link saturation | Extreme packets-per-second, high byte volume |

---

## Repository Layout

```text
ML-DDoS/
├── agent/                         # Evidence-Grounded Cognitive Forensics Engine
│   ├── engine.py                  # ReAct loop, strict JSON parser, self-correction & tool gate
│   ├── guardrails.py              # Confidence routing, L4/flood invariants, quote faithfulness & SERA admission
│   └── prompt.py                  # Truthful Evidence Pack, Holmes Route-1 & anti-injection delimiters
│
├── common/                        # Core Shared Infrastructure
│   ├── config.py                  # Unified YAML + .env loader
│   └── storage.py                 # Thread-safe SQLite WAL (alerts, stats, IPC actions, verified samples)
│
├── configs/                       # Runtime Policies
│   └── config.yaml                # LLM, detection, enforcement, clustering, distillation & security policy
│
├── data/                          # Training Datasets & Parallel Fetcher
│   ├── fetch.py                   # Parallel HuggingFace CIC dataset downloader with Range resume
│   ├── raw/                       # CIC-DDoS2019 (train/test) & CIC-DoS2017 CSVs
│   ├── parsed/                    # Normalized intermediate dataset
│   └── divided/                   # Train/test partitions
│
├── detect/                        # Real-Time & Offline Detection Plane
│   ├── gatekeeper.py              # NFStream collector, dual ML + TreeSHAP + Z-Score + hot-reload
│   └── replay.py                  # Offline CSV/Parquet replay with in-RAM MockXDP (Windows/Linux)
│
├── eval/                          # Scopus Q2/Q1 Reproducible Benchmark Suite
│   ├── prepare.py                 # Leakage-aware cross-day bundle & stratified anchor generator
│   └── bench.py                   # Exp 1–4 (Baselines, Decision-Impact, Drift Distillation, Security)
│
├── docs/                          # Literature Collection (38 PDFs + PAPERS.md)
│
├── logs/                          # Persistent Runtime Storage
│
├── models/                        # Production Models & Anchor Replay Buffer
│   ├── XGBoost.pkl                # Multi-class gradient boosted classifier (18 classes, 26 features)
│   ├── IsolationForest.pkl        # Unsupervised anomaly detector
│   ├── labels.pkl                 # LabelEncoder (18 classes)
│   └── stats.pkl                  # Per-feature baseline stats for DrLLM Z-Score grounding
│
├── prevent/                       # Kernel-Space Data Plane & Policy Validation
│   ├── enforcer.py                # BPF map manager, IPC action consumer & stats sync
│   ├── policy.py                  # Deterministic <1 ms XDP policy validator & packet matcher
│   └── xdp.c                      # eBPF/XDP C filter (VLAN, LPM whitelist, LRU blacklist, 32-slot rule_map, per-CPU stats)
│
├── scripts/                       # Simulation & Stress-Testing Suites
│   └── simulate.sh                # 16-in-1 raw socket DDoS attack generator
│
├── src/                           # Training & Continual Distillation Pipeline
│   ├── distill.py                 # Harm-Guarded Continual Distillation (Anchor Replay + Shadow Rollback)
│   ├── parser.py                  # Raw dataset normalization & cleaning
│   ├── serializer.py              # Streaming Parquet conversion
│   └── trainer.py                 # Multi-class XGBoost + IsolationForest training
│
├── tests/                         # Automated Pytest Verification Suite
│   ├── test_phase1.py             # Config, storage migration, IPC, 18-class BM25 RAG, dashboard
│   ├── test_phase2.py             # Gatekeeper confidence/Z-scores, guardrails, engine, ShieldGPT APIs
│   └── test_phase345.py           # Distillation/rollback, XDP policy validator, clustering, replay, stats
│
├── tools/                         # ReAct Forensic Tool Implementations
│   ├── execute.py                 # Cross-process IPC unban/extend/XDP-rule executor
│   ├── rag.py                     # 18-class BM25 RFC + MITRE ATT&CK knowledge base
│   ├── read.py                    # SQLite alert, flow & metric reader
│   └── search.py                  # Recidivism history & /24 subnet cluster search
│
├── ui/                            # Security Operations Center
│   └── dashboard.py               # Real-time Web SOC, coarse clustering, token bucket & ShieldGPT APIs
│
├── requirements.txt               # System Python dependencies
├── LICENSE                        # CC BY-NC 4.0 Non-Commercial License
└── README.md
```

---

## Quick Start

### 1. System Requirements

* **Operating System:** Linux with Kernel `>= 5.15` (Native Linux or WSL2 with kernel headers).
* **Privileges:** Root access (`sudo`) required for eBPF/XDP driver attachment and raw socket packet operations.

Install the required build toolchain and eBPF dependencies:

```bash
sudo apt-get update && sudo apt-get install -y \
    clang \
    llvm \
    libelf-dev \
    bpfcc-tools \
    python3-bpfcc \
    linux-headers-$(uname -r) \
    libpcap-dev \
    iptables \
    iproute2 \
    python3-pip \
    python3-dev
```

### 2. Environment Setup

Clone the repository and initialize the Python virtual environment:

```bash
git clone https://github.com/Hugnd-UIT/ML-LLM-DDoS.git
cd ML-LLM-DDoS

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

Configure your environment variables:

```bash
cp .env.example .env
```

Define your LLM API credentials in `.env`:

```ini
LLM_API_KEY=your_api_key_here
LLM_URL=https://api.xkiro.com/v1
LLM_MODEL=mistralai/mistral-large-2512
NETWORK_INTERFACE=eth0
```

### 3. Execution

#### Linux Live Mode (eBPF/XDP + NFStream)

```bash
# Terminal 1: Launch the Web SOC Console (:8080)
python3 ui/dashboard.py 8080

# Terminal 2: Attach eBPF/XDP and start the Gatekeeper (root required)
sudo python3 detect/gatekeeper.py --interface eth0

# Terminal 3: Run traffic attack simulations
sudo bash scripts/simulate.sh
```

#### Windows / Linux Offline Replay & Benchmark Mode (No `sudo` / BCC Required)

```bash
# Replay real CIC-DDoS2019 flows through in-RAM MockXDP + Dual ML into Dashboard DB
python detect/replay.py --replay data/raw/CIC-DDoS2019/test/Syn.csv --limit 500 --mock-xdp

# Run full unit & integration test suite
python -m pytest -v tests/

# Run Scopus Q2/Q1 Benchmark Suite (Exp 1–4 -> eval/report.md & eval/results.json)
python eval/bench.py --cap 2000
```

Navigate to `http://localhost:8080` to view live traffic telemetry, in-kernel drop counters, and real-time forensic reasoning chains.

---

## License

This project is released under the **Creative Commons Attribution-NonCommercial 4.0 International Public License (CC BY-NC 4.0)**.

```text
NON-COMMERCIAL RESEARCH LICENSE SUMMARY:
You are free to share, copy, and adapt this material for non-commercial,
educational, and academic research purposes. Commercial distribution, proprietary
integration, sublicensing, and resale are strictly prohibited without explicit
written permission.
```

Refer to [`LICENSE`](LICENSE) for the full legal text.

<p align="right">(<a href="#readme-top">back to top</a>)</p>
