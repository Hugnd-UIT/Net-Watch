# Literature Collection: ML, LLM & eBPF/XDP for DDoS Detection and Mitigation

Total local PDFs in `docs/`: **38 PDFs** (3 existing + 35 downloaded from arXiv via systematic sweep of 361+ OpenAlex/arXiv candidates).

## 1. Core LLM + DDoS Detection, Investigation & Mitigation (9 PDFs)

| # | File | Year | Venue / arXiv | Core Mechanism |
| :-: | :--- | :---: | :--- | :--- |
| 1 | [ShieldGPT An LLM-based Framework for DDoS Mitigation.pdf](ShieldGPT%20An%20LLM-based%20Framework%20for%20DDoS%20Mitigation.pdf) *(existing)* | 2024 | ACM APNet 2024 | YaTC detector + GPT-4 traffic representation (5 packets + stats) + explain & mitigate prompts. |
| 2 | [DrLLM Prompt-Enhanced DDoS Resistance Method with LLMs.pdf](DrLLM%20Prompt-Enhanced%20DDoS%20Resistance%20Method%20with%20LLMs.pdf) *(existing)* | 2025 | arXiv:2409.10561 | Global 5-tuple Knowledge Embedding + Token Embedding + CoD/CoT zero-shot DDoS classification. |
| 3 | [DoLLM How Large Language Models Understanding Network Flow Data to Detect Carpet Bombing DDoS.pdf](DoLLM%20How%20Large%20Language%20Models%20Understanding%20Network%20Flow%20Data%20to%20Detect%20Carpet%20Bombing%20DDoS.pdf) | 2024 | arXiv:2405.07638 | Frozen Llama2-7B (bidirectional attention) + Flow Sequentializer/Tokenizer for Carpet-Bombing DDoS. |
| 4 | [Proactive DDoS Detection and Mitigation in Decentralized SDN via Port-Level Monitoring and Zero-Training LLMs.pdf](Proactive%20DDoS%20Detection%20and%20Mitigation%20in%20Decentralized%20SDN%20via%20Port-Level%20Monitoring%20and%20Zero-Training%20LLMs.pdf) | 2025 | Expert Systems w/ Apps (arXiv:2511.00460) | Port-level stats + zero-training DeepSeek-v3 ICL + source-port blocking in dSDN. |
| 5 | [Holmes An Evidence-Grounded LLM Agent for Auditable DDoS Investigation in Cloud Networks.pdf](Holmes%20An%20Evidence-Grounded%20LLM%20Agent%20for%20Auditable%20DDoS%20Investigation%20in%20Cloud%20Networks.pdf) | 2026 | arXiv:2601.14601 | Hierarchical funnel + PCAP Evidence Pack + Quote-constrained JSON + OpenPangu-7B SRE agent. |
| 6 | [Intelligent Detection and Mitigation of Carpet-Bombing DDoS Attacks in SDN Using RAG and LLMs.pdf](Intelligent%20Detection%20and%20Mitigation%20of%20Carpet-Bombing%20DDoS%20Attacks%20in%20SDN%20Using%20RAG%20and%20LLMs.pdf) | 2026 | arXiv:2605.26307 | FAISS vector RAG + Gemma-4-31B-IT for zero-training Carpet-Bombing DDoS mitigation in SDN. |
| 7 | [Interpretable Anomaly-Based DDoS Detection in AI-RAN with XAI and LLMs.pdf](Interpretable%20Anomaly-Based%20DDoS%20Detection%20in%20AI-RAN%20with%20XAI%20and%20LLMs.pdf) | 2025 | arXiv:2507.21193 | Anomaly-based DDoS detection in AI-RAN combining XAI feature attributions with LLM explanations. |
| 8 | [I2C-GRPO Insight Importance Checklist for RL in Multi-Agent DDoS Alert Triage.pdf](I2C-GRPO%20Insight%20Importance%20Checklist%20for%20RL%20in%20Multi-Agent%20DDoS%20Alert%20Triage.pdf) | 2026 | arXiv:2611.17534 | RL-trained Qwen3-4B multi-agent triage on DDoS/botnet/infiltration alerts via insight checklists. |
| 9 | [AI-Native Closed-Loop Security for 6G-Enabled Cyber-Physical Systems.pdf](AI-Native%20Closed-Loop%20Security%20for%206G-Enabled%20Cyber-Physical%20Systems.pdf) | 2026 | arXiv:2606.08173 | Closed-loop edge-to-network 6G CPS security architecture integrating ML & LLM agents. |

## 2. Critical Stress-Tests, Agentic RAG, Experience Libraries & Local SLMs (10 PDFs)

| # | File | Year | Venue / arXiv | Core Mechanism |
| :-: | :--- | :---: | :--- | :--- |
| 10 | [Should LLM Agents Override a Strong Intrusion Detector Measuring Corrections and Harms.pdf](Should%20LLM%20Agents%20Override%20a%20Strong%20Intrusion%20Detector%20Measuring%20Corrections%20and%20Harms.pdf) | 2026 | IEEE / arXiv:2612.06885 | **MUST-READ:** Stress-tests XGBoost + SHAP + Qwen3-4B Agent override; proves unrestricted overrides cause 20% Harm Rate! |
| 11 | [SERA-IDS Structured Experience Retrieval-Augmented Intrusion Detection with Small Language Models.pdf](SERA-IDS%20Structured%20Experience%20Retrieval-Augmented%20Intrusion%20Detection%20with%20Small%20Language%20Models.pdf) | 2026 | arXiv:2610.03999 | Confidence-gated Structured Experience Library enabling local SLMs (Llama 3.1, Phi-4, Qwen2.5:7B) without fine-tuning. |
| 12 | [MA-IDS Multi-Agent RAG Framework for IoT Network Intrusion Detection with an Experience Library.pdf](MA-IDS%20Multi-Agent%20RAG%20Framework%20for%20IoT%20Network%20Intrusion%20Detection%20with%20an%20Experience%20Library.pdf) | 2026 | IEEE SMC 2026 (arXiv:2604.05458) | Two-agent RAG + self-building FAISS Experience Library converting misclassifications into rules. |
| 13 | [From Detection to Response A Deep Learning and RAG Framework for Network Intrusion Mitigation.pdf](From%20Detection%20to%20Response%20A%20Deep%20Learning%20and%20RAG%20Framework%20for%20Network%20Intrusion%20Mitigation.pdf) | 2026 | arXiv:2605.17960 | Ensemble binary DNNs + top-5 anomalous feature RAG + local LLM citation-grounded mitigation reports. |
| 14 | [Think Fast Real-Time IoT Intrusion Reasoning Using IDS and LLMs at the Edge Gateway.pdf](Think%20Fast%20Real-Time%20IoT%20Intrusion%20Reasoning%20Using%20IDS%20and%20LLMs%20at%20the%20Edge%20Gateway.pdf) | 2025 | arXiv:2511.18230 | 6 lightweight edge ML models + compact telemetry snapshot (<1.2 KB) to LLM for real-time edge reasoning. |
| 15 | [CyberRAG An Agentic RAG Cyber Attack Classification and Reporting Tool.pdf](CyberRAG%20An%20Agentic%20RAG%20Cyber%20Attack%20Classification%20and%20Reporting%20Tool.pdf) | 2025 | FGCS (arXiv:2507.02424) | Agentic RAG orchestrating specialist classifiers + iterative retrieve-and-reason loop for FP reduction. |
| 16 | [LLM-Assisted Resource-Aware Online AutoML for IoT Intrusion Detection.pdf](LLM-Assisted%20Resource-Aware%20Online%20AutoML%20for%20IoT%20Intrusion%20Detection.pdf) | 2026 | IEEE OJ-COMS (arXiv:2612.40143) | LLM-designed online AutoML workflow (Adaptive Random Forest, 0.0835 ms/sample, prequential test-then-train). |
| 17 | [Hackphyr A Local Fine-Tuned LLM Agent for Network Security Environments.pdf](Hackphyr%20A%20Local%20Fine-Tuned%20LLM%20Agent%20for%20Network%20Security%20Environments.pdf) | 2024 | arXiv:2409.11276 | Local LoRA fine-tuned 7B agent (`Zephyr-7B`) matching GPT-4 on network security agent tasks. |
| 18 | [HuntGPT Integrating ML Anomaly Detection and XAI with Large Language Models.pdf](HuntGPT%20Integrating%20ML%20Anomaly%20Detection%20and%20XAI%20with%20Large%20Language%20Models.pdf) | 2026 | Telecom (arXiv:2309.16021) | Random Forest + SHAP/LIME + GPT-3.5 conversational dashboard for explainable threat hunting. |
| 19 | [KNOWML Improving Generalization of ML-NIDS with Attack Knowledge Graphs.pdf](KNOWML%20Improving%20Generalization%20of%20ML-NIDS%20with%20Attack%20Knowledge%20Graphs.pdf) | 2026 | IEEE EuroS&P 2026 (arXiv:2506.19802) | Attack knowledge graphs improving generalization of anomaly-based ML-NIDS to evolving variants. |

## 3. Explainable LLM-NIDS, Traffic LLMs & Surveys (7 PDFs)

| # | File | Year | Venue / arXiv | Core Mechanism |
| :-: | :--- | :---: | :--- | :--- |
| 20 | [Towards Explainable Network Intrusion Detection using Large Language Models.pdf](Towards%20Explainable%20Network%20Intrusion%20Detection%20using%20Large%20Language%20Models.pdf) *(existing)* | 2024 | arXiv:2408.04342 | Empirical proof that LLMs are ~7,000x slower & weak as direct NetFlow classifiers, best as RAG/explainer companions. |
| 21 | [eX-NIDS A Framework for Explainable Network Intrusion Detection Leveraging Large Language Models.pdf](eX-NIDS%20A%20Framework%20for%20Explainable%20Network%20Intrusion%20Detection%20Leveraging%20Large%20Language%20Models.pdf) | 2025 | Computers & Elec. Eng. (arXiv:2507.16241) | CTI Prompt Augmenter + NetFlow specs grounding GPT-4 / Llama3 NIDS explanations (+20% accuracy). |
| 22 | [Explaining Tree Model Decisions in Natural Language for Network Intrusion Detection.pdf](Explaining%20Tree%20Model%20Decisions%20in%20Natural%20Language%20for%20Network%20Intrusion%20Detection.pdf) | 2023 | arXiv:2310.19658 | Translates decision-tree NIDS paths to natural-language LLM explanations with human evaluation. |
| 23 | [Large Language Models for Network Intrusion Detection Systems Foundations Implementations and Future Directions.pdf](Large%20Language%20Models%20for%20Network%20Intrusion%20Detection%20Systems%20Foundations%20Implementations%20and%20Future%20Directions.pdf) | 2025 | arXiv:2507.04752 | Survey: Cognitive NIDS taxonomy (Processor, Detector, Explainer, Controller) & open challenges. |
| 24 | [Network Intrusion Detection Evolution from Conventional Approaches to LLM Collaboration and Emerging Risks.pdf](Network%20Intrusion%20Detection%20Evolution%20from%20Conventional%20Approaches%20to%20LLM%20Collaboration%20and%20Emerging%20Risks.pdf) | 2025 | arXiv:2510.23313 | Survey: ML → LLM collaboration, offensive LLM evasion (*AdvTG*), RAG backdoors, and mitigation strategies. |
| 25 | [NetLLM Adapting Large Language Models for Networking.pdf](NetLLM%20Adapting%20Large%20Language%20Models%20for%20Networking.pdf) | 2024 | ACM SIGCOMM 2024 (arXiv:2402.02338) | Foundational multimodal networking LLM adaptation framework. |
| 26 | [TrafficLLM Enhancing Large Language Models for Network Traffic Analysis with Generic Traffic Representation.pdf](TrafficLLM%20Enhancing%20Large%20Language%20Models%20for%20Network%20Traffic%20Analysis%20with%20Generic%20Traffic%20Representation.pdf) | 2025 | arXiv:2504.04222 | Generic traffic tokenization & dual-stage PEFT tuning across 229 traffic types (detection + generation). |

## 4. eBPF / XDP + ML DDoS, LLM-to-eBPF Synthesis & Agent Security (9 PDFs)

| # | File | Year | Venue / arXiv | Core Mechanism |
| :-: | :--- | :---: | :--- | :--- |
| 27 | [A Flow-Based IDS Using Machine Learning in eBPF.pdf](A%20Flow-Based%20IDS%20Using%20Machine%20Learning%20in%20eBPF.pdf) | 2021 | arXiv:2102.09980 | Fixed-point Decision Tree running inside eBPF kernel (>20% speedup vs user space). |
| 28 | [SmartX Intelligent Sec A Security Framework Based on Machine Learning and eBPF XDP.pdf](SmartX%20Intelligent%20Sec%20A%20Security%20Framework%20Based%20on%20Machine%20Learning%20and%20eBPF%20XDP.pdf) | 2024 | arXiv:2410.20244 | eBPF/XDP packet capture + BiLSTM classifier (99.3% F1) + `xdp-filter` IP drop. |
| 29 | [eBPF-Based Real-Time DDoS Mitigation for IoT Edge Devices.pdf](eBPF-Based%20Real-Time%20DDoS%20Mitigation%20for%20IoT%20Edge%20Devices.pdf) | 2025 | arXiv:2508.00851 | Real-time eBPF/XDP rate-based dropping (>97% drop efficiency) on Raspberry Pi edge hardware. |
| 30 | [ML Defender aRGus NDR An Open-Source Embedded ML NIDS over eBPF XDP.pdf](ML%20Defender%20aRGus%20NDR%20An%20Open-Source%20Embedded%20ML%20NIDS%20over%20eBPF%20XDP.pdf) | 2026 | arXiv:2604.04952 | C++20 eBPF/XDP + ZeroMQ + Dual-Score Fast Detector + Random Forest; measures distribution-transfer failure. |
| 31 | [A Feature-Rich Embedded NIDS with eBPF XDP Detector and Architecture Trade-offs.pdf](A%20Feature-Rich%20Embedded%20NIDS%20with%20eBPF%20XDP%20Detector%20and%20Architecture%20Trade-offs.pdf) | 2026 | arXiv:2609.12605 | Ericsson eBPF/XDP + GoFlowMeter + Isolation Forest on live CIC-DDoS2019 replay (monolithic vs gRPC vs Kafka). |
| 32 | [eBPF-Based Cybersecurity Mechanisms A Systematic Literature Review.pdf](eBPF-Based%20Cybersecurity%20Mechanisms%20A%20Systematic%20Literature%20Review.pdf) | 2026 | IJIS (arXiv:2608.27511) | PRISMA SLR of 54 eBPF security studies (2018–2026); documents 100% adversarial ML gap & 87% testbed-only gap. |
| 33 | [KEN Kernel Extensions using Natural Language.pdf](KEN%20Kernel%20Extensions%20using%20Natural%20Language.pdf) | 2023 | arXiv:2312.05531 | LLM + symbolic execution + BPF verifier feedback loop synthesizing eBPF C programs from English. |
| 34 | [Mobius Injection From One-Shot Prompt Injection to Sustained Resource Exhaustion in AI Agent Infrastructure.pdf](Mobius%20Injection%20From%20One-Shot%20Prompt%20Injection%20to%20Sustained%20Resource%20Exhaustion%20in%20AI%20Agent%20Infrastructure.pdf) | 2026 | arXiv:2605.11442 | Demonstrates one-shot prompt injection escalating into sustained resource exhaustion (DoS) in AI agent pipelines. |
| 35 | [Kernel-Layer Runtime Defense for LLM Agents Against Indirect Prompt Injection.pdf](Kernel-Layer%20Runtime%20Defense%20for%20LLM%20Agents%20Against%20Indirect%20Prompt%20Injection.pdf) | 2026 | arXiv:2611.36530 | Enforces kernel-level runtime boundaries via eBPF to protect LLM agents from indirect prompt injection. |

## 5. Additional Non-arXiv Key References Screened via OpenAlex (Paywalled / Conference Proceedings)

These 12 key peer-reviewed papers (2025–2026) were screened via OpenAlex abstracts and are included in the comparative gap matrix (`research_gaps.md`):
- **ReAct-IDS** (IEEE TNSM 2026, `10.1109/tnsm.2026.3755833`) — ReAct 3B LLM zero-day screening layer on ML+Autoencoder cascade; uncovers 0.07 claim faithfulness on unknown verdicts.
- **PACE** (IEEE BigData 2025, `10.1109/bigdata66926.2025.11401967`) — Formal verification of LLM-generated firewall policies for eBPF.
- **LLMP4** (Future Internet 2026, `10.3390/fi0004773955`) — LLM → typed policy IR → deterministic validator (<3 ms) → P4 programmable data plane with prompt-injection testing.
- **DTAC** (EuroSec 2026, `10.1145/3803525.3804985`) — Decision-Tree automatic configuration of entangled DDoS defense policies (confining LLM to manual extraction).
- **SentinelsGuard AI** (IEEE ICOSAAS 2026, `10.1109/icosaas68663.2026.11648534`) — XGBoost + RAG + LLM + SQLite + Dashboard for DDoS (no eBPF/XDP, no auto-unban).
- **Two-Stage ML & AI-Agent SDWN** (IEEE ISCIT 2026, `10.1109/iscit70453.2026.11695354`) — Random Forest + Qwen LLM verification + SDN rate limiting.
- **On-Premise LLM DDoS Mitigation** (Procedia Computer Science 2025, `10.1016/j.procs.2025.09.260`) — Local LLM + flow classifier for private real-time DDoS mitigation.
- **CLA** (Information Sciences 2026, `10.1016/j.ins.2026.123896`) — UMAP + Leiden alert community detection + LLM for false-positive reduction.
- **RAG-Targeted Adversarial Attack on LLM Threat Mitigation** (IEEE BigData 2025) — Demonstrates RAG poisoning degrading DDoS mitigation recommendations.
- **C-LLM-FW** (JATIT 2026, `10.5281/zenodo.20253557`) — Contrastive learning + distilled LLM encoder firewall vs XGBoost & DoLLM.
- **DMKG** (IEEE/ACM IWQoS 2026) — Multimodal Knowledge Graph grounding for LLM DDoS defense.
- **Generative & Agentic AI for NIDS: SLR** (IJIS 2026) — Systematic literature review of generative & agentic AI for NIDS.

## 6. Additional Multi-Agent SOC & Rule-Repair References (2 PDFs)

| # | File | Year | Venue / arXiv | Core Mechanism |
| :-: | :--- | :---: | :--- | :--- |
| 36 | [AgentSOC A Multi-Layer Agentic AI Framework for Security Operations Automation.pdf](AgentSOC%20A%20Multi-Layer%20Agentic%20AI%20Framework%20for%20Security%20Operations%20Automation.pdf) | 2026 | IEEE ICAIC (arXiv:2604.20134) | Multi-layer agentic SOC framework (normalization, hypothesis generation, graph feasibility check, risk-based action planning). |
| 37 | [GRIDAI Generating and Repairing Intrusion Detection Rules via Multiple LLM Agents.pdf](GRIDAI%20Generating%20and%20Repairing%20Intrusion%20Detection%20Rules%20via%20Multiple%20LLM%20Agents.pdf) | 2025 | arXiv:2510.13257 | Multi-agent LLM collaboration with tool validation for generating & repairing web/IDS signature rules. |
| 38 | [A Multi-Layer Cloud-IDS Pipeline with LLM and Adaptive Q-Learning Calibration.pdf](A%20Multi-Layer%20Cloud-IDS%20Pipeline%20with%20LLM%20and%20Adaptive%20Q-Learning%20Calibration.pdf) | 2026 | arXiv:2605.15889 | Multi-gate cloud IDS (Q-Learning confidence threshold + ChromaDB + LLM); mentions future retraining only, no online ML weight update & no eBPF/XDP. |
