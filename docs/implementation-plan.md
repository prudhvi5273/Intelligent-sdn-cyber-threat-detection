# Implementation Plan & Milestones

| Stage | Milestone | Deliverables | Verification Criteria |
| :--- | :--- | :--- | :--- |
| **Stage 1** | Project Foundation | Directory structure, `src/config.py`, `src/utils/logger.py`, `.gitignore`, `requirements*.txt` | Clean imports & repository layout |
| **Stage 2** | Environment Configuration | Windows `.venv` (`torch`, `sklearn`, `imblearn`, `scapy`, `fastapi`), `tshark 4.6.9`, Ubuntu setup script | All packages import cleanly; `tshark` verified |
| **Stage 3** | Dataset Preparation | `dataset.py`, `preprocessing.py`, `feature_selection.py`, `smote_balancer.py` | Zero data leakage; SMOTE train-only verified |
| **Stage 4** | Hybrid CNN-LSTM | `sequence_builder.py`, `cnn_lstm.py`, `trainer.py`, `evaluator.py`, `train_pipeline.py` | Synthetic + full CICIDS2017 training & plots |
| **Stage 5** | SDN Environment | `mininet_topology.py`, `ryu_controller.py`, `setup_ubuntu_sdn.sh` | `pingAll` 0% loss; OVS connected to Ryu |
| **Stage 6** | Wireshark & Flow Extraction | `wireshark_capture.py`, `flow_extractor.py` | PCAP -> bidirectional CICIDS flow vectors |
| **Stage 7** | CNN-LSTM & SDN Integration | `detector.py`, `mitigation_client.py`, `live_monitor.py` | Malicious flows trigger Ryu REST `/ids/mitigate` |
| **Stage 8** | Live Dashboard | `telemetry_store.py`, `app.py` | Real-time API & UI backed by SQLite + Ryu |
| **Stage 9** | End-to-End Testing | `tests/*.py`, `experiments/run_mininet_experiment.py` | `pytest` passes; attacker blocked, normal traffic passes |
| **Stage 10** | Final Documentation | Complete `docs/*`, `README.md`, `CHANGELOG.md`, `PROJECT_PROGRESS.md` | Verified repo sync & reproducible runbook |
