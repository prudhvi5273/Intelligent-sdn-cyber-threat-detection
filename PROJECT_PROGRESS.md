# Project Progress Tracker

**Project Title:** Intelligent Cyber Threat Detection and Automated Prevention in Network Environments  
**Workspace:** `c:\Users\prudh\OneDrive\Documents\Finalyear project`  
**Last Updated:** 2026-12-23

---

## Phase Status Overview

| Phase | Description | Status | Notes |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Environment Inspection & Project Foundation | **Completed** | `.gitignore`, `requirements.txt`, `requirements-sdn.txt`, `src/config.py`, `src/utils/logger.py`, `.venv`, `git init -b main`. |
| **Phase 2** | CICIDS2017 Preprocessing, Feature Selection & SMOTE | **Completed (Verified on Full CICIDS2017)** | Downloaded 8 CICIDS2017 CSVs via `scripts/download_dataset.py`; cleaned `2,497,980` rows across `15` classes; 70/15/15 leak-free split; top `30` RF+MI features selected; training-only SMOTE balanced `1,748,585 -> 600,000`. |
| **Phase 3** | PyTorch Hybrid CNN-LSTM Model, Training & Evaluation | **Completed (Verified on Full CICIDS2017)** | Trained `HybridCNNLSTM` (`best_epoch=9`, `val_acc=0.9990`, `test_acc=0.9991`, `macro_f1=0.8966`, `weighted_f1=0.9992`). Generated accuracy/loss curves, confusion matrix, per-class F1, and saved `artifacts/cnn_lstm_model.pt`. |
| **Phase 4** | Mininet, Open vSwitch & Ryu SDN Controller | **SDN Stack & Controller Live-Verified (Awaiting Sudo Mininet Run)** | Ubuntu 24.04 VM configured via SSH (`127.0.0.1:2222`) with `mininet 2.3.0`, `openvswitch-switch 3.3.9` (active), `tshark 4.2.2`, `os-ken 5.0.0`, `torch 2.15.0+cpu`. Verified `src/sdn/ryu_controller.py` live on OF `0.0.0.0:6653` & embedded REST `0.0.0.0:8080` (`GET /ids/status` HTTP 200). |
| **Phase 5** | Wireshark/tshark Capture & Live Flow Extractor | **Completed (Verified)** | `src/capture/wireshark_capture.py`, `src/capture/flow_extractor.py` (Scapy bidirectional flow extraction + `tshark 4.6.9` PCAP parsing verified via `pytest`). |
| **Phase 6** | CNN-LSTM & SDN Integration | **Completed (Verified on Real Checkpoint)** | `src/inference/detector.py`, `src/sdn/mitigation_client.py`, `scripts/live_monitor.py`. Verified `ThreatDetector` loading trained 15-class checkpoint on both Windows and Ubuntu (`/home/ubuntu/.venv-sdn/bin/python`). |
| **Phase 7** | Automated OpenFlow Attack Mitigation | **Code Complete / Awaiting Sudo Mininet Run** | `IDSSDNController.install_drop_rule` & `remove_drop_rule` in `src/sdn/ryu_controller.py` (priority 100, timeouts, deduplication, `PortScan` wildcard-port scope, protected IP guard). |
| **Phase 8** | Real-Time Dashboard & Telemetry | **Completed (API Verified)** | `src/dashboard/app.py`, `src/dashboard/telemetry_store.py` (SQLite telemetry & FastAPI routes verified via `TestClient` serving real `0.999133` model evaluation metrics). |
| **Phase 9** | End-to-End Experimental Evaluation, Diagrams & PPT | **ML Evaluation & 15-Slide PPT Complete / SDN Live Run Pending Sudo** | Full CICIDS2017 results & plots saved in `experiments/`; 15-slide VVIT presentation generated (`docs/Intelligent_SDN_Cyber_Threat_Detection_PPT.pptx`); `experiments/run_mininet_experiment.py` synced to Ubuntu awaiting `sudo` approval. |
| **Phase 10** | GitHub Continuous Push & Verification | **Active & Verified** | Repository `https://github.com/prudhvi5273/Intelligent-sdn-cyber-threat-detection` authenticated as `prudhvi5273` and synced with `origin/main`. |

---

## Tests Performed & Results (Verified)
- `.\.venv\Scripts\python.exe -m pytest -v`: **5 passed, 1 warning in 300.14s** (verified after `ryu_controller.py` OS-Ken 5.0 update).
- Ubuntu Live Controller Check: `/home/ubuntu/.venv-sdn/bin/python src/sdn/ryu_controller.py --wsapi-port 8080 --ofp-tcp-listen-port 6653` -> `0.0.0.0:6653` & `0.0.0.0:8080` listening, `GET /ids/status` returned HTTP 200 JSON.
- Ubuntu Model Loading Check: `ThreatDetector(auto_mitigate=False)` loaded `15` classes and `30` features inside `/home/ubuntu/.venv-sdn`.

## Known Issues & Next Steps
- See [docs/troubleshooting.md](docs/troubleshooting.md) for resolved bugs (`os-ken 5.0.0` `OSKenApp` & removed `wsgi` module, `vboxsf` permission workaround via `/home/ubuntu/finalyear_project`, `normalize_label` hyphen bug, `scapy.all` Windows hang).
- **Single Remaining Step (Requires User `sudo` Approval/Password in Ubuntu):** Run the OS-Ken controller + `sudo /home/ubuntu/.venv-sdn/bin/python /home/ubuntu/finalyear_project/experiments/run_mininet_experiment.py` to record live Mininet PCAPs, OpenFlow `DROP` rules, and normal-traffic continuity metrics, then push final results.

---

## Environment Inspection Summary (Verified)
- **Host OS / Hardware:** Windows 11, 15.72 GB RAM, Intel Core i5-1335U (12 logical cores), ~124.75 GB free on `C:`.
- **Python (Host):** `3.13.14` (`pip 26.1.2`); ML/DL packages absent globally -> isolating in `.venv`.
- **WSL2:** Not installed.
- **VirtualBox:** `7.1.8r168469` installed; Host-Only adapter `192.168.56.1/24` active; existing `"ubuntu"` VM (`Ubuntu_64`, 4 GB RAM, 2 CPUs, 25 GB VDI, currently powered off).
- **Wireshark:** `4.6.9` (`tshark.exe`, `Wireshark.exe`, `Npcap 1.88`) installed at `C:\Program Files\Wireshark\`.
- **Git / GitHub:** `git 2.53.0.windows.2` installed; `gh` CLI absent; GitHub credential entry present in Windows Credential Manager; existing repos on `prudhvi5273`: `bubbling_task`, `ledgerline`, `pythonproject` (no final-year project repo yet).
- **CICIDS2017 Dataset:** Not present locally; remote UNB URL verification pending.
