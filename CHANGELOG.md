# Changelog

All notable changes and development milestones for this project are recorded in chronological order.

## [0.3.0] - 2026-12-15
### Added
- Reproducible CICIDS2017 CSV downloader (`scripts/download_dataset.py`) fetching all 8 `MachineLearningCVE` files.
- Trained and evaluated `HybridCNNLSTM` on full CICIDS2017 (`2,497,980` clean rows, `15` classes, `30` RF+MI features, training-only SMOTE `1,748,585 -> 600,000`), achieving `99.91%` test accuracy (`Macro F1=0.8966`, `Weighted F1=0.9992`).
- Generated real evaluation reports (`experiments/reports/*`), confusion matrix, accuracy/loss curves, SMOTE distribution, and per-class F1 plots (`experiments/plots/*`).
- Saved preprocessing config and selected features (`artifacts/selected_features.json`, `artifacts/preprocessing_config.json`).

### Fixed
- Fixed `normalize_label` in `src/data/dataset.py` where `.replace("", "-")` inserted hyphens between characters.
- Optimized CSV loading and deduplication in `src/data/dataset.py` (`na_values` C-level parsing and single-pass duplicate count).

## [0.2.0] - 2026-12-14
### Added
- Complete multi-stage documentation under `docs/` (`project-overview.md`, `problem-statement.md`, `requirements.md`, `implementation-plan.md`, `environment-setup.md`, `dataset-documentation.md`, `model-documentation.md`, `sdn-documentation.md`, `integration-documentation.md`, `testing-report.md`, `experimental-results.md`, `troubleshooting.md`).
- Standalone Mermaid diagrams in `diagrams/system-architecture.mmd` and `diagrams/network-topology.mmd`.
- `data/README.md`, `CHANGELOG.md`, `results/`, and `screenshots/` directories.
- Real `tshark 4.6.9` verification test (`test_tshark_pcap_inspection_and_summary`).

### Fixed
- Resolved Windows `scapy.all` import hang by switching to targeted Scapy layer/utils imports.
- Fixed `evaluator.py` writing `classification_report.txt` into global `experiments/reports/` during temporary test runs.

## [0.1.0] - 2026-12-14
### Added
- Initial project structure, `.gitignore`, `requirements.txt`, `requirements-sdn.txt`, `src/config.py`, `src/utils/logger.py`.
- CICIDS2017 cleaning & leak-free preprocessing (`src/data/`), RF+MI feature selection, train-only SMOTE, and multi-flow sequence builder (`src/features/`).
- PyTorch `HybridCNNLSTM`, training loop, early stopping, and evaluation metrics/plots (`src/models/`).
- Wireshark/`tshark` PCAP capture and CICIDS2017-aligned bidirectional flow extractor (`src/capture/`).
- Real-time `ThreatDetector` (`src/inference/`), `MitigationClient`, Mininet topology, and Ryu OpenFlow 1.3 controller (`src/sdn/`).
- SQLite `TelemetryStore` and FastAPI live SOC dashboard (`src/dashboard/`).
- Automated `pytest` suite (`tests/`), `scripts/train_pipeline.py`, `scripts/live_monitor.py`, `scripts/setup_ubuntu_sdn.sh`, and `experiments/run_mininet_experiment.py`.
