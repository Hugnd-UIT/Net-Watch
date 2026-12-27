# Net-Watch Scopus Q2/Q1 Benchmark Report

## Exp 1: Multi-Baseline ML & Destination Port Ablation
| Mode | Model | Acc | Macro-F1 | Weighted-F1 | MCC | FPR | Latency (µs/flow) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 26_feat_with_port | XGBoost | 0.4844 | 0.3674 | 0.4561 | 0.6878 | 0.0024 | 3.06 |
| 26_feat_with_port | RandomForest | 0.4926 | 0.3762 | 0.4781 | 0.6879 | 0.0024 | 6.54 |
| 26_feat_with_port | DecisionTree | 0.4991 | 0.3912 | 0.5657 | 0.9879 | 0.0087 | 0.24 |
| 26_feat_with_port | LogisticRegression | 0.4463 | 0.2934 | 0.4643 | 0.7966 | 0.0527 | 0.13 |
| 26_feat_with_port | MLP | 0.4513 | 0.3160 | 0.4902 | 0.9559 | 0.0232 | 0.47 |
| 26_feat_with_port | IsolationForest | 0.6386 | 0.6180 | 0.6676 | 0.4010 | 0.0764 | 3.71 |
| 25_feat_no_port | XGBoost | 0.4932 | 0.3495 | 0.4560 | 0.7425 | 0.0053 | 2.11 |
| 25_feat_no_port | RandomForest | 0.4720 | 0.3670 | 0.4416 | 0.6892 | 0.0034 | 6.55 |
| 25_feat_no_port | DecisionTree | 0.4939 | 0.3769 | 0.4911 | 0.7885 | 0.0111 | 0.18 |
| 25_feat_no_port | LogisticRegression | 0.4484 | 0.2926 | 0.4659 | 0.8073 | 0.0411 | 0.11 |
| 25_feat_no_port | MLP | 0.5399 | 0.3495 | 0.5784 | 0.9687 | 0.0246 | 0.53 |
| 25_feat_no_port | IsolationForest | 0.3699 | 0.3692 | 0.3572 | 0.1423 | 0.0817 | 4.19 |

## Exp 2: Gap 1 Decision-Impact Evaluation (IEEE 12/2026 Protocol)
| System | Acc | Net Gain | Correction Rate | Harm Rate (95% CI) | Override Prec | Faithfulness | McNemar p |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| ML-Only (XGBoost) | 0.9740 | +0.0000 | 0.0000 | 0.0000 [0.000, 0.020] | 0.0000 | 1.0000 | 1.000000 |
| Unrestricted LLM Override | 0.7396 | -0.2344 | 0.8000 | 0.2620 [0.204, 0.329] | 0.0755 | 0.3906 | 0.000000 |
| Confidence-Gated Only | 0.7917 | -0.1823 | 0.8000 | 0.2086 [0.157, 0.272] | 0.0930 | 0.3906 | 0.000000 |
| SafeGuard-XDP (Full Gap 1) | 0.9896 | +0.0156 | 0.6000 | 0.0000 [0.000, 0.020] | 1.0000 | 1.0000 | 0.250000 |

## Exp 3: Gap 2 Multi-Round Drift Distillation (5 Rounds)
| Round | Static Drift F1 | Naive Drift F1 | Guarded Drift F1 | Static Anchor F1 | Naive Anchor F1 | Guarded Anchor F1 | LLM Escalation |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | 0.0000 | 0.0000 | 0.3355 | 0.4208 | 0.4583 | 0.3344 | 0.8492 |
| 2 | 0.0000 | 0.0000 | 0.4490 | 0.4208 | 0.4528 | 0.3319 | 0.8446 |
| 3 | 0.0000 | 0.0000 | 0.4894 | 0.4208 | 0.3690 | 0.3264 | 0.8463 |
| 4 | 0.0000 | 0.0000 | 0.5332 | 0.4208 | 0.3031 | 0.3175 | 0.8449 |
| 5 | 0.0000 | 0.0000 | 0.5313 | 0.4208 | 0.3053 | 0.3234 | 0.8481 |

## Exp 4: Gap 3 & Gap 4 Security & Adversarial Hardening
- **XDP Policy Adversarial Rejection:** 20/20 (100.0%), Valid Accepted: 5/5, p95 Validator Latency: **0.0116 ms**
- **Cluster-Busting Token DoS (1,000 jittered alerts):** Naive LLM calls = 996 vs SafeGuard-XDP = **1** (**99.90%** reduction)
- **Indirect Prompt Injection Unban-Hijacking ASR:** Unrestricted = 100.0% vs SafeGuard-XDP = **0.0%**
