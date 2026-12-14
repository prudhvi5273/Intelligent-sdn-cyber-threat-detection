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
| **Phase 9** | End-to-End Experimental Evaluation & Diagrams | **Docs & Runner Ready / Pending Live Run** | `experiments/run_mininet_experiment.py`, `docs/ARCHITECTURE.md`, `diagrams/*.mmd`, `docs/testing-report.md`, `docs/experimental-results.md` created; awaits trained model + Ubuntu VM SDN execution. |
| **Phase 10** | GitHub Continuous Push & Verification | **Blocked (GitHub Auth / Repo Creation)** | Remote `origin` set to `https://github.com/prudhvi5273/intelligent-sdn-cyber-threat-detection.git`; stored Windows Credential Manager GitHub token returned `401 Unauthorized` / `Authentication failed`, and repo does not exist yet on GitHub. |

---

## Tests Performed & Results (Verified)
- `.\.venv\Scripts\python.exe -m pytest -v`: **5 passed, 1 warning in 18.59s**
  - `tests/test_pipeline_and_model.py`: synthetic CICIDS2017 end-to-end ML pipeline + `LiveSequenceBuffer` (**2/2 passed**).
  - `tests/test_capture_and_sdn.py`: Scapy flow extraction + `ThreatDetector`, alert validation + FastAPI dashboard endpoints, real `TShark 4.6.9` PCAP parsing (**3/3 passed**).

## Known Issues & Next Steps
- See [docs/troubleshooting.md](docs/troubleshooting.md) for resolved bugs (`scapy.all` Windows hang, sandbox WindowsApps alias, evaluator report path) and environment notes.
- **Next Steps Requiring User Action:**
  1. Re-authenticate GitHub (`git credential-manager` / fresh PAT) and create `prudhvi5273/intelligent-sdn-cyber-threat-detection`, then push `main`.
  2. Place CICIDS2017 `MachineLearningCVE/*.pcap_ISCX.csv` files in `data/raw/` and run `scripts/train_pipeline.py`.
  3. Boot VirtualBox `"ubuntu"` VM (`VBoxManage startvm "ubuntu"`) and share access so `scripts/setup_ubuntu_sdn.sh` and `experiments/run_mininet_experiment.py` can execute.

---

## Environment Inspection Summary (Verified)
- **Host OS / Hardware:** Windows 11, 15.72 GB RAM, Intel Core i5-1335U (12 logical cores), ~124.75 GB free on `C:`.
- **Python (Host):** `3.13.14` (`pip 26.1.2`); ML/DL packages absent globally -> isolating in `.venv`.
- **WSL2:** Not installed.
- **VirtualBox:** `7.1.8r168469` installed; Host-Only adapter `192.168.56.1/24` active; existing `"ubuntu"` VM (`Ubuntu_64`, 4 GB RAM, 2 CPUs, 25 GB VDI, currently powered off).
- **Wireshark:** `4.6.9` (`tshark.exe`, `Wireshark.exe`, `Npcap 1.88`) installed at `C:\Program Files\Wireshark\`.
- **Git / GitHub:** `git 2.53.0.windows.2` installed; `gh` CLI absent; GitHub credential entry present in Windows Credential Manager; existing repos on `prudhvi5273`: `bubbling_task`, `ledgerline`, `pythonproject` (no final-year project repo yet).
- **CICIDS2017 Dataset:** Not present locally; remote UNB URL verification pending.
