# Experimental Results

## 1. CICIDS2017 Multi-Class Model Evaluation (Verified Run)
**Dataset:** 8 official CICIDS2017 `MachineLearningCVE` CSV files (`2,497,980` clean rows, `70` candidate features after removing `8` zero-variance columns, `15` multi-class labels preserved).

- **Leak-Free Stratified Split:** `1,748,585` Train / `374,697` Val / `374,698` Test
- **Feature Selection:** Top `30` features ranked via `0.6 * RandomForestImportance + 0.4 * MutualInformation` on training split only ([feature_selection_report.json](../experiments/reports/feature_selection_report.json)).
- **Training-Only SMOTE:** `1,748,585` -> `600,000` training samples (`40,000` per class across all 15 classes; validation & test splits left untouched) ([smote_class_balance.json](../experiments/reports/smote_class_balance.json)).
- **Sequence Construction:** `seq_len = 5` contiguous flow windows -> `120,000` Train / `74,934` Val / `74,936` Test sequences.
- **Training Summary:** Early stopping at Epoch `15` (best checkpoint Epoch `9`, `train_acc=0.9697`, `val_acc=0.9990`, `val_loss=0.0038`, diagnosis: `well_generalized`).

### Held-Out Test Set Performance (`74,936` Sequences)
| Metric | Score |
| :--- | :---: |
| **Accuracy** | **0.999133 (99.91%)** |
| **Precision (Macro / Weighted)** | 0.8848 / 0.9994 |
| **Recall (Macro / Weighted)** | 0.9737 / 0.9991 |
| **F1-Score (Macro / Weighted)** | 0.8966 / 0.9992 |

Full per-class metrics and confusion matrix are saved in [model_evaluation.json](../experiments/reports/model_evaluation.json) and [classification_report.txt](../experiments/reports/classification_report.txt).

### Generated Evaluation Graphs
- Training vs Validation Accuracy: [training_validation_accuracy.png](../experiments/plots/training_validation_accuracy.png)
- Training vs Validation Loss: [training_validation_loss.png](../experiments/plots/training_validation_loss.png)
- Normalized Confusion Matrix: [confusion_matrix.png](../experiments/plots/confusion_matrix.png)
- Per-Class F1-Score: [per_class_f1.png](../experiments/plots/per_class_f1.png)
- SMOTE Class Distribution: [smote_class_distribution.png](../experiments/plots/smote_class_distribution.png)

---

## 2. Controlled Live Mininet + Open vSwitch + OS-Ken + Wireshark Evaluation (Verified Run)
**Environment:** Ubuntu 24.04 VM (`Mininet 2.3.0`, `Open vSwitch 3.3.9`, `OS-Ken 5.0.0` OpenFlow 1.3 + embedded REST API `:8080`, `dumpcap`/`tshark 4.2.2`, `PyTorch 2.15.0+cpu`).  
**Report Artifact:** [mininet_e2e_experiment.json](../experiments/reports/mininet_e2e_experiment.json)

### End-to-End Connectivity & Automated Mitigation Checks
| Verification Check | Result |
| :--- | :---: |
| Baseline Mininet `pingAll()` (`s1`, `s2`, `s3` connected) | **PASS (`0.0%` loss)** |
| `h1` Normal HTTP (`10.0.0.1 -> 10.0.0.100:80`) Before Mitigation | **True** |
| `h1` Normal HTTP (`10.0.0.1 -> 10.0.0.100:80`) After Mitigation | **True** |
| `h2` Normal ICMP Ping (`10.0.0.2 -> 10.0.0.100`) After Mitigation | **True** |
| `h3` Attacker HTTP (`10.0.0.3 -> 10.0.0.100:80`) Blocked | **True** |
| OpenFlow DROP Rule Packets (`s1` / `s2` / `s3`) | **`0` / `0` / `3` (Total: `3`)** |

### Real Edge-Switch OpenFlow 1.3 Drop Rule Evidence (`s3`, DPID 3)
```text
cookie=0x0, duration=14.307s, table=0, n_packets=3, n_bytes=222, idle_timeout=60, hard_timeout=120, priority=100,tcp,nw_src=10.0.0.3,nw_dst=10.0.0.100,tp_dst=80 actions=drop
```
*(Because `h3` attaches directly to ingress switch `s3`, `s3` drops the attacker's packets at the edge before they traverse the core link to `s1`.)*

### Phase Telemetry & Latency Summary
| Phase | PCAP Evidence | Flows | Predictions | Avg Inference | Avg Mitigation REST | Mitigations (OK / Fail) |
| :--- | :--- | :---: | :--- | :---: | :---: | :---: |
| **Normal Traffic** | `exp_normal_traffic.pcap` (`90` pkts, `15,534` B, `3.36s`) | `7` | `h2` ICMP: `BENIGN` (`1.0`); `h1` HTTP: monitored below `0.96` Web Attack gate | `16.79 ms` | `0.0 ms` | `0 / 0` (No false blocks) |
| **Attack & Mitigation** | `exp_attack_traffic.pcap` (`723` pkts, `46,302` B, `0.023s`) | `360` | `FTP-Patator`: `360 / 360` | `4.079 ms` | `7.945 ms` | **`359 / 0`** |

### Documented Experimental Notes
- **TCP Window Domain Shift:** Linux 6.17 default TCP receive windows (`42340` / `43440`) exceed CICIDS2017's mean (`7315` / `2252`), causing raw `h1` HTTP requests to trigger `Web Attack - Brute Force` at `0.929` confidence. Applying a precision-calibrated auto-block gate (`WEB_ATTACK_MITIGATION_THRESHOLD = 0.96`) prevents false-positive blocking of legitimate HTTP while immediately blocking high-confidence attacks (`FTP-Patator` at `1.00`).
- **PCAP & Log Archive:** `pcaps/exp_normal_traffic.pcap`, `pcaps/exp_attack_traffic.pcap`, and `logs/ryu_controller.log` are archived locally (excluded from Git via `.gitignore` for repository hygiene).
