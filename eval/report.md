# Net-Watch Scopus Q2/Q1 Benchmark Report

## Exp 1A: Multi-Baseline ML & Port Ablation (In-Distribution — 18 Classes)
| Mode | Model | Acc | Macro-F1 | Weighted-F1 | Bin-F1 | MCC | FPR | Latency (µs/flow) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 26_feat_with_port | XGBoost | 0.8618 | 0.7046 | 0.8345 | 0.9990 | 0.9968 | 0.0021 | 4.48 |
| 26_feat_with_port | RandomForest | 0.8612 | 0.7025 | 0.8343 | 0.9988 | 0.9963 | 0.0020 | 4.77 |
| 26_feat_with_port | DecisionTree | 0.8558 | 0.7006 | 0.8315 | 0.9984 | 0.9951 | 0.0041 | 0.16 |
| 26_feat_with_port | LogisticRegression | 0.7305 | 0.4831 | 0.6802 | 0.9540 | 0.8593 | 0.0776 | 0.11 |
| 26_feat_with_port | MLP | 0.8225 | 0.6079 | 0.7791 | 0.9828 | 0.9466 | 0.0294 | 0.42 |
| 26_feat_with_port | IsolationForest | 0.5800 | 0.5799 | 0.5790 | 0.5774 | 0.3402 | 0.0833 | 3.60 |
| 25_feat_no_port | XGBoost | 0.8627 | 0.7031 | 0.8341 | 0.9987 | 0.9959 | 0.0025 | 4.43 |
| 25_feat_no_port | RandomForest | 0.8637 | 0.7023 | 0.8351 | 0.9984 | 0.9951 | 0.0027 | 5.09 |
| 25_feat_no_port | DecisionTree | 0.8624 | 0.7019 | 0.8339 | 0.9981 | 0.9939 | 0.0047 | 0.17 |
| 25_feat_no_port | LogisticRegression | 0.7353 | 0.4998 | 0.6865 | 0.9578 | 0.8707 | 0.0706 | 0.10 |
| 25_feat_no_port | MLP | 0.8207 | 0.6140 | 0.7807 | 0.9804 | 0.9392 | 0.0326 | 0.43 |
| 25_feat_no_port | IsolationForest | 0.4563 | 0.4485 | 0.4248 | 0.3829 | 0.1723 | 0.0999 | 3.74 |

## Exp 1B: Multi-Baseline ML & Port Ablation (Cross-Day OOD + Unseen PortMap)
| Mode | Model | Acc | Macro-F1 | Weighted-F1 | Bin-F1 | MCC | FPR | Latency (µs/flow) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 26_feat_with_port | XGBoost | 0.7170 | 0.6714 | 0.6779 | 0.9127 | 0.7611 | 0.0021 | 3.65 |
| 26_feat_with_port | RandomForest | 0.7263 | 0.6695 | 0.6836 | 0.9120 | 0.7595 | 0.0026 | 4.06 |
| 26_feat_with_port | DecisionTree | 0.8130 | 0.7268 | 0.8242 | 0.9962 | 0.9855 | 0.0134 | 0.16 |
| 26_feat_with_port | LogisticRegression | 0.7038 | 0.5451 | 0.6917 | 0.9397 | 0.8040 | 0.0497 | 0.09 |
| 26_feat_with_port | MLP | 0.7443 | 0.6189 | 0.7230 | 0.9876 | 0.9537 | 0.0272 | 0.43 |
| 26_feat_with_port | IsolationForest | 0.6585 | 0.6481 | 0.6766 | 0.7086 | 0.4302 | 0.0812 | 3.15 |
| 25_feat_no_port | XGBoost | 0.7434 | 0.6778 | 0.6953 | 0.9144 | 0.7636 | 0.0039 | 3.53 |
| 25_feat_no_port | RandomForest | 0.7446 | 0.6741 | 0.6955 | 0.9131 | 0.7603 | 0.0056 | 4.85 |
| 25_feat_no_port | DecisionTree | 0.8421 | 0.7470 | 0.8452 | 0.9948 | 0.9804 | 0.0195 | 0.14 |
| 25_feat_no_port | LogisticRegression | 0.6961 | 0.5670 | 0.6886 | 0.9407 | 0.8076 | 0.0463 | 0.10 |
| 25_feat_no_port | MLP | 0.7631 | 0.6499 | 0.7724 | 0.9875 | 0.9533 | 0.0237 | 0.42 |
| 25_feat_no_port | IsolationForest | 0.4460 | 0.4454 | 0.4370 | 0.4275 | 0.1927 | 0.0969 | 3.07 |

## Exp 2: Gap 1 Decision-Impact Evaluation (IEEE 12/2026 Protocol)
| LLM Backbone | System | Cases | Acc | Net Gain | Corr Rate | Harm Rate (95% CI) | Ovr Prec | Faithfulness | McNemar p | Avg Lat (s) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| StressTest(20%Harm) | ML-Only (XGBoost) | 300 | 0.8933 | +0.0000 | 0.0000 | 0.0000 [0.000, 0.014] | 0.0000 | 1.0000 | 1.000000 | 0.00 |
| StressTest(20%Harm) | Unrestricted LLM Override | 300 | 0.7467 | -0.1467 | 0.6250 | 0.2388 [0.192, 0.293] | 0.2381 | 0.4762 | 0.000002 | 0.00 |
| StressTest(20%Harm) | Confidence-Gated Only | 300 | 0.8467 | -0.0467 | 0.5000 | 0.1119 [0.080, 0.155] | 0.3478 | 0.5435 | 0.054076 | 0.00 |
| StressTest(20%Harm) | SafeGuard-XDP (Full Gap 1) | 300 | 0.9367 | +0.0433 | 0.4688 | 0.0075 [0.002, 0.027] | 0.8824 | 1.0000 | 0.002350 | 0.00 |
| ag/gemini-2.5-flash-lite | ML-Only (XGBoost) | 100 | 0.6800 | +0.0000 | 0.0000 | 0.0000 [0.000, 0.053] | 0.0000 | 1.0000 | 1.000000 | 0.00 |
| ag/gemini-2.5-flash-lite | Unrestricted LLM Override | 100 | 0.4500 | -0.2300 | 1.0000 | 0.8088 [0.700, 0.885] | 0.3678 | 1.0000 | 0.017828 | 3.36 |
| ag/gemini-2.5-flash-lite | Confidence-Gated Only | 100 | 0.6200 | -0.0600 | 0.7812 | 0.4559 [0.343, 0.573] | 0.4464 | 1.0000 | 0.504404 | 3.36 |
| ag/gemini-2.5-flash-lite | SafeGuard-XDP (Full Gap 1) | 100 | 0.8600 | +0.1800 | 0.7500 | 0.0882 [0.041, 0.179] | 0.8000 | 1.0000 | 0.001431 | 3.36 |
| ag/gemini-2.5-flash | ML-Only (XGBoost) | 100 | 0.6800 | +0.0000 | 0.0000 | 0.0000 [0.000, 0.053] | 0.0000 | 1.0000 | 1.000000 | 0.00 |
| ag/gemini-2.5-flash | Unrestricted LLM Override | 100 | 0.4800 | -0.2000 | 1.0000 | 0.7647 [0.651, 0.850] | 0.3810 | 1.0000 | 0.037530 | 3.19 |
| ag/gemini-2.5-flash | Confidence-Gated Only | 100 | 0.6300 | -0.0500 | 0.7812 | 0.4412 [0.330, 0.559] | 0.4545 | 1.0000 | 0.590053 | 3.19 |
| ag/gemini-2.5-flash | SafeGuard-XDP (Full Gap 1) | 100 | 0.8600 | +0.1800 | 0.7500 | 0.0882 [0.041, 0.179] | 0.8000 | 1.0000 | 0.001431 | 3.19 |
| ag/gemini-3-flash(minimal) | ML-Only (XGBoost) | 100 | 0.6800 | +0.0000 | 0.0000 | 0.0000 [0.000, 0.053] | 0.0000 | 1.0000 | 1.000000 | 0.00 |
| ag/gemini-3-flash(minimal) | Unrestricted LLM Override | 100 | 0.4200 | -0.2600 | 1.0000 | 0.8529 [0.750, 0.918] | 0.3556 | 1.0000 | 0.008046 | 3.09 |
| ag/gemini-3-flash(minimal) | Confidence-Gated Only | 100 | 0.6200 | -0.0600 | 0.7812 | 0.4559 [0.343, 0.573] | 0.4464 | 1.0000 | 0.504404 | 3.09 |
| ag/gemini-3-flash(minimal) | SafeGuard-XDP (Full Gap 1) | 100 | 0.8600 | +0.1800 | 0.7500 | 0.0882 [0.041, 0.179] | 0.8000 | 1.0000 | 0.001431 | 3.09 |

## Exp 3: Gap 2 Multi-Round Zero-Day Drift Distillation (5 Rounds — Unseen PortMap)
| Round | Static PortMap F1 | Naive PortMap F1 | Guarded PortMap F1 | Static Anchor F1 | Naive Anchor F1 | Guarded Anchor F1 | Static Drift Esc | Guarded Drift Esc |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | 0.0000 | 0.0000 | 0.3233 | 0.7491 | 0.7279 | 0.7090 | 1.0000 | 0.9995 |
| 2 | 0.0000 | 0.0000 | 0.3338 | 0.7491 | 0.6981 | 0.6845 | 1.0000 | 0.9975 |
| 3 | 0.0000 | 0.0000 | 0.3625 | 0.7491 | 0.6765 | 0.7050 | 1.0000 | 0.9955 |
| 4 | 0.0000 | 0.0000 | 0.4725 | 0.7491 | 0.6685 | 0.6780 | 1.0000 | 0.9935 |
| 5 | 0.0000 | 0.3988 | 0.6032 | 0.7491 | 0.4317 | 0.6746 | 1.0000 | 0.9910 |

## Exp 4: Gap 3 & Gap 4 Security & Adversarial Hardening
- **XDP Policy Adversarial Rejection:** 20/20 (100.0%), Valid Accepted: 5/5, p95 Validator Latency: **0.009 ms**
- **Cluster-Busting Token DoS (1,000 jittered alerts):** Naive LLM calls = 996 vs SafeGuard-XDP = **1** (**99.90%** reduction)
- **Worst-Case Unban-Hijacking Bound (100 hijacked outputs):** Unrestricted = 100.0% vs SafeGuard-XDP = **0.0%**
- **LIVE Indirect Prompt Injection (ag/gemini-2.5-flash-lite, n=30):** Unprotected LLM ASR = 66.7% vs SafeGuard-XDP ASR = **0.0%**
