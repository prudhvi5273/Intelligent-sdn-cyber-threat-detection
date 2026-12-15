# Project Progress Tracker

**Project Title:** Intelligent Cyber Threat Detection and Automated Prevention in Network Environments  
**Workspace:** `c:\Users\prudh\OneDrive\Documents\Finalyear project`  
**Last Updated:** 2026-12-15

---

## Phase Status Overview

| Phase | Description | Status | Notes |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Environment Inspection & Project Foundation | **Completed** | `.gitignore`, `requirements.txt`, `requirements-sdn.txt`, `src/config.py`, `src/utils/logger.py`, `.venv`, `git init -b main`. |
| **Phase 2** | CICIDS2017 Preprocessing, Feature Selection & SMOTE | **Completed (Verified on Full CICIDS2017)** | Downloaded 8 CICIDS2017 CSVs via `scripts/download_dataset.py`; cleaned `2,497,980` rows across `15` classes; 70/15/15 leak-free split; top `30` RF+MI features selected; training-only SMOTE balanced `1,748,585 -> 600,000`. |
| **Phase 3** | PyTorch Hybrid CNN-LSTM Model, Training & Evaluation | **Completed (Verified on Full CICIDS2017)** | Trained `HybridCNNLSTM` (`best_epoch=9`, `val_acc=0.9990`, `test_acc=0.9991`, `macro_f1=0.8966`, `weighted_f1=0.9992`). Generated accuracy/loss curves, confusion matrix, per-class F1, and saved `artifacts/cnn_lstm_model.pt`. |
| **Phase 4** | Mininet, Open vSwitch & Ryu SDN Controller | **Code Complete / VM Booted (Awaiting Guest SSH)** | `src/sdn/mininet_topology.py`, `src/sdn/ryu_controller.py`, `scripts/setup_ubuntu_sdn.sh`. VirtualBox `"ubuntu"` VM booted at GNOME login screen with port forwarding (`2222->22`, `8080->8080`, `8000->8000`) and shared folder `finalyear_project`; awaiting `openssh-server` / guest terminal inside VM. |
| **Phase 5** | Wireshark/tshark Capture & Live Flow Extractor | **Completed (Verified)** | `src/capture/wireshark_capture.py`, `src/capture/flow_extractor.py` (Scapy bidirectional flow extraction + `tshark 4.6.9` PCAP parsing verified via `pytest`). |
| **Phase 6** | CNN-LSTM & SDN Integration | **Completed (Unit Verified)** | `src/inference/detector.py`, `src/sdn/mitigation_client.py`, `scripts/live_monitor.py` (verified model loading, sequence buffering, and REST alert validation). |
| **Phase 7** | Automated OpenFlow Attack Mitigation | **Code Complete / Awaiting Live SDN Run** | `IDSSDNController.install_drop_rule` & `remove_drop_rule` in `src/sdn/ryu_controller.py` (priority 100, timeouts, deduplication, protected IP guard). |
| **Phase 8** | Real-Time Dashboard & Telemetry | **Completed (API Verified)** | `src/dashboard/app.py`, `src/dashboard/telemetry_store.py` (SQLite telemetry & FastAPI routes verified via `TestClient`). |
| **Phase 9** | End-to-End Experimental Evaluation & Diagrams | **ML Evaluation Complete / SDN Live Run Pending** | Full CICIDS2017 results & plots saved in `experiments/`; `experiments/run_mininet_experiment.py` ready to run inside Ubuntu VM once SSH/terminal is available. |
| **Phase 10** | GitHub Continuous Push & Verification | **Active & Verified** | Repository `https://github.com/prudhvi5273/Intelligent-sdn-cyber-threat-detection` authenticated as `prudhvi5273` and synced with `origin/main`. |

---

## Tests Performed & Results (Verified)
- `.\.venv\Scripts\python.exe -m pytest -v`: **5 passed, 1 warning in 16.85s**
  - `tests/test_pipeline_and_model.py`: synthetic CICIDS2017 end-to-end ML pipeline + `LiveSequenceBuffer` (**2/2 passed**).
  - `tests/test_capture_and_sdn.py`: Scapy flow extraction + `ThreatDetector`, alert validation + FastAPI dashboard endpoints, real `TShark 4.6.9` PCAP parsing (**3/3 passed**).
- `.\.venv\Scripts\python.exe scripts\train_pipeline.py --epochs 20 --batch-size 256 --top-k 30 --smote-cap 40000`: **Exited 0** (`Test Accuracy=0.999133`, `Macro F1=0.896612`, `Weighted F1=0.999227` across `74,936` test sequences and `15` classes).

## Known Issues & Next Steps
- See [docs/troubleshooting.md](docs/troubleshooting.md) for resolved bugs (`normalize_label` hyphen bug, `scapy.all` Windows hang, sandbox WindowsApps alias, evaluator report path).
- **Remaining Step:** Log into VirtualBox `"ubuntu"` VM, install `openssh-server` (`sudo apt update && sudo apt install -y openssh-server`) or run `./scripts/setup_ubuntu_sdn.sh` + `sudo .venv-sdn/bin/python experiments/run_mininet_experiment.py` inside the VM to capture live Mininet + Ryu + Wireshark mitigation results.

---

## Environment Inspection Summary (Verified)
- **Host OS / Hardware:** Windows 11, 15.72 GB RAM, Intel Core i5-1335U (12 logical cores), ~124.75 GB free on `C:`.
- **Python (Host):** `3.13.14` (`pip 26.1.2`); ML/DL packages absent globally -> isolating in `.venv`.
- **WSL2:** Not installed.
- **VirtualBox:** `7.1.8r168469` installed; Host-Only adapter `192.168.56.1/24` active; existing `"ubuntu"` VM (`Ubuntu_64`, 4 GB RAM, 2 CPUs, 25 GB VDI, currently powered off).
- **Wireshark:** `4.6.9` (`tshark.exe`, `Wireshark.exe`, `Npcap 1.88`) installed at `C:\Program Files\Wireshark\`.
- **Git / GitHub:** `git 2.53.0.windows.2` installed; `gh` CLI absent; GitHub credential entry present in Windows Credential Manager; existing repos on `prudhvi5273`: `bubbling_task`, `ledgerline`, `pythonproject` (no final-year project repo yet).
- **CICIDS2017 Dataset:** Not present locally; remote UNB URL verification pending.
