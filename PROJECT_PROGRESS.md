# Project Progress Tracker

**Project Title:** Intelligent Cyber Threat Detection and Automated Prevention in Network Environments  
**Workspace:** `c:\Users\prudh\OneDrive\Documents\Finalyear project`  
**Last Updated:** 2026-12-26

---

## Phase Status Overview

| Phase | Description | Status | Notes |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Environment Inspection & Project Foundation | **Completed** | `.gitignore`, `requirements.txt`, `requirements-sdn.txt`, `src/config.py`, `src/utils/logger.py`, `.venv`, `git init -b main`. |
| **Phase 2** | CICIDS2017 Preprocessing, Feature Selection & SMOTE | **Completed** | Downloaded 8 CICIDS2017 CSVs; cleaned `2,497,980` rows across `15` classes; 70/15/15 leak-free split; top `30` RF+MI features selected; training-only SMOTE balanced `1,748,585 -> 600,000`. |
| **Phase 3** | PyTorch Hybrid CNN-LSTM Model, Training & Evaluation | **Completed** | Trained `HybridCNNLSTM` (`best_epoch=9`, `val_acc=0.9990`, `test_acc=0.9991`, `macro_f1=0.8966`, `weighted_f1=0.9992`). Saved plots & `artifacts/cnn_lstm_model.pt`. |
| **Phase 4** | Mininet, Open vSwitch & Ryu/OS-Ken SDN Controller | **Completed** | Ubuntu 24.04 VM with `mininet 2.3.0`, `openvswitch-switch 3.3.9`, `tshark 4.2.2`, `os-ken 5.0.0`, `torch 2.15.0+cpu`. All 3 switches (`DPIDs [1, 2, 3]`) connected with `0.0%` baseline ping loss. |
| **Phase 5** | Wireshark/dumpcap Capture & Live Flow Extractor | **Completed** | Fixed staging capture (`dumpcap -P` + `tcpdump` fallback, `0644` permissions). Captured real `exp_normal_traffic.pcap` (`90` pkts) and `exp_attack_traffic.pcap` (`723` pkts). |
| **Phase 6** | CNN-LSTM & SDN Integration | **Completed** | Real checkpoint inference (`4.079 ms` avg attack flow, `16.79 ms` avg normal flow) communicating over REST (`7.945 ms` avg mitigation response) to OS-Ken. |
| **Phase 7** | Automated OpenFlow Attack Mitigation | **Completed** | Verified `359` successful DROP rules with `0` failures; `s3` ingress switch dropped `3` post-mitigation attacker packets (`n_packets=3, n_bytes=222`); `h1` HTTP & `h2` ping preserved (`True`). |
| **Phase 8** | Real-Time Dashboard & Telemetry | **Completed** | FastAPI + SQLite dashboard serving live telemetry and real `0.999133` evaluation metrics (`GET /`, `/api/overview`, `/api/model-evaluation` HTTP 200). |
| **Phase 9** | End-to-End Experimental Evaluation, Diagrams & PPT | **Completed** | Saved `experiments/reports/mininet_e2e_experiment.json`, CICIDS2017 plots, architecture/topology diagrams, and 15-slide VVIT PPTX. |
| **Phase 10** | GitHub Continuous Push & Verification | **Completed** | Repository `https://github.com/prudhvi5273/Intelligent-sdn-cyber-threat-detection` synced with `origin/main`. |

---

## Final Verified Live Experiment Checks
- `baseline_connectivity_ok`: **True** (`0.0%` packet loss)
- `h1_http_before_ok`: **True**
- `h1_normal_http_continues`: **True**
- `h2_normal_ping_continues`: **True**
- `h3_attacker_http_blocked`: **True**
- `attacker_drop_rule_packets_by_switch`: **`{'s1': 0, 's2': 0, 's3': 3}`** (`s3` drops `h3` traffic at ingress edge)
- `attack_summary`: `360 / 360` `FTP-Patator` detected, `359` successful mitigations, `0` failed, `4.079 ms` avg inference, `7.945 ms` avg mitigation REST response.

---

## Environment Inspection Summary (Verified)
- **Host OS / Hardware:** Windows 11, 15.72 GB RAM, Intel Core i5-1335U (12 logical cores), ~124.75 GB free on `C:`.
- **Python (Host):** `3.13.14` (`pip 26.1.2`); ML/DL packages absent globally -> isolating in `.venv`.
- **WSL2:** Not installed.
- **VirtualBox:** `7.1.8r168469` installed; Host-Only adapter `192.168.56.1/24` active; existing `"ubuntu"` VM (`Ubuntu_64`, 4 GB RAM, 2 CPUs, 25 GB VDI, currently powered off).
- **Wireshark:** `4.6.9` (`tshark.exe`, `Wireshark.exe`, `Npcap 1.88`) installed at `C:\Program Files\Wireshark\`.
- **Git / GitHub:** `git 2.53.0.windows.2` installed; `gh` CLI absent; GitHub credential entry present in Windows Credential Manager; existing repos on `prudhvi5273`: `bubbling_task`, `ledgerline`, `pythonproject` (no final-year project repo yet).
- **CICIDS2017 Dataset:** Not present locally; remote UNB URL verification pending.
