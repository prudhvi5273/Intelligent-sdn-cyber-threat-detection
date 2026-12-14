# Project Progress Tracker

**Project Title:** Intelligent Cyber Threat Detection and Automated Prevention in Network Environments  
**Workspace:** `c:\Users\prudh\OneDrive\Documents\Finalyear project`  
**Last Updated:** 2026-12-14

---

## Phase Status Overview

| Phase | Description | Status | Notes |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Environment Inspection & Project Foundation | **Completed** | `.gitignore`, `requirements.txt`, `requirements-sdn.txt`, `src/config.py`, `src/utils/logger.py`, `.venv` (`torch 2.15.0`, `scikit-learn 1.10.0`, `imbalanced-learn 0.14.2`, `scapy`, `fastapi`), `git init -b main`. |
| **Phase 2** | CICIDS2017 Preprocessing, Feature Selection & SMOTE | **Code Complete / Awaiting Dataset** | `src/data/dataset.py`, `src/data/preprocessing.py`, `src/features/feature_selection.py`, `src/features/smote_balancer.py`, `src/features/sequence_builder.py` (unit/integration verified; awaiting real CICIDS2017 CSVs in `data/raw/`). |
| **Phase 3** | PyTorch Hybrid CNN-LSTM Model, Training & Evaluation | **Code Complete / Awaiting Dataset** | `src/models/cnn_lstm.py`, `src/models/trainer.py`, `src/models/evaluator.py`, `scripts/train_pipeline.py` (verified via `pytest`; awaiting real CICIDS2017 training run). |
| **Phase 4** | Mininet, Open vSwitch & Ryu SDN Controller | **Code Complete / Awaiting Ubuntu VM Access** | `src/sdn/mininet_topology.py`, `src/sdn/ryu_controller.py`, `scripts/setup_ubuntu_sdn.sh` (awaiting Ubuntu VM boot + SSH/terminal access to install & run Mininet/OVS/Ryu). |
| **Phase 5** | Wireshark/tshark Capture & Live Flow Extractor | **Completed (Verified)** | `src/capture/wireshark_capture.py`, `src/capture/flow_extractor.py` (Scapy bidirectional flow extraction + `tshark 4.6.9` PCAP parsing verified via `pytest`). |
| **Phase 6** | CNN-LSTM & SDN Integration | **Completed (Unit Verified)** | `src/inference/detector.py`, `src/sdn/mitigation_client.py`, `scripts/live_monitor.py` (verified model loading, sequence buffering, and REST alert validation). |
| **Phase 7** | Automated OpenFlow Attack Mitigation | **Code Complete / Awaiting Live SDN Run** | `IDSSDNController.install_drop_rule` & `remove_drop_rule` in `src/sdn/ryu_controller.py` (priority 100, timeouts, deduplication, protected IP guard). |
| **Phase 8** | Real-Time Dashboard & Telemetry | **Completed (API Verified)** | `src/dashboard/app.py`, `src/dashboard/telemetry_store.py` (SQLite telemetry & FastAPI routes verified via `TestClient`). |
| **Phase 9** | End-to-End Experimental Evaluation & Diagrams | **Pending** | `experiments/run_mininet_experiment.py` and `docs/ARCHITECTURE.md` created; awaits trained model + Ubuntu VM SDN execution. |
| **Phase 10** | GitHub Continuous Push & Verification | **Awaiting Repo Confirmation** | Local `git` initialized and Milestone 1 committed; no remote project repo exists on `prudhvi5273` yet. Awaiting user confirmation to create/link GitHub repository. |

---

## Environment Inspection Summary (Verified)
- **Host OS / Hardware:** Windows 11, 15.72 GB RAM, Intel Core i5-1335U (12 logical cores), ~124.75 GB free on `C:`.
- **Python (Host):** `3.13.14` (`pip 26.1.2`); ML/DL packages absent globally -> isolating in `.venv`.
- **WSL2:** Not installed.
- **VirtualBox:** `7.1.8r168469` installed; Host-Only adapter `192.168.56.1/24` active; existing `"ubuntu"` VM (`Ubuntu_64`, 4 GB RAM, 2 CPUs, 25 GB VDI, currently powered off).
- **Wireshark:** `4.6.9` (`tshark.exe`, `Wireshark.exe`, `Npcap 1.88`) installed at `C:\Program Files\Wireshark\`.
- **Git / GitHub:** `git 2.53.0.windows.2` installed; `gh` CLI absent; GitHub credential entry present in Windows Credential Manager; existing repos on `prudhvi5273`: `bubbling_task`, `ledgerline`, `pythonproject` (no final-year project repo yet).
- **CICIDS2017 Dataset:** Not present locally; remote UNB URL verification pending.
