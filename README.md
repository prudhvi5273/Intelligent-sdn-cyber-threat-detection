# Intelligent Cyber Threat Detection and Automated Prevention in Network Environments

A complete end-to-end **Deep Learning (Hybrid CNN-LSTM) + Software-Defined Networking (Mininet, Open vSwitch, Ryu)** intrusion detection and automated mitigation framework trained on the **CICIDS2017** multi-class dataset and integrated with **Wireshark (`tshark`)** packet capture and a live **FastAPI** monitoring dashboard.

---

## Key Capabilities
- **Multi-Class CICIDS2017 Pipeline (`src/data/`, `src/features/`)**: Automated cleaning (whitespace stripping, label normalization, `Infinity`/`NaN` handling, deduplication, zero-variance pruning), leak-free 70/15/15 stratified splitting, Random Forest + Mutual Information feature selection, and training-only SMOTE balancing.
- **Hybrid CNN-LSTM (`src/models/`)**: PyTorch 1D-CNN per-flow spatial feature extractor paired with a 2-layer LSTM over contiguous multi-flow temporal windows (`seq_len=5`), trained with `AdamW`, LR scheduling, early stopping, overfitting diagnostics, and full evaluation curves + confusion matrix.
- **SDN Testbed (`src/sdn/`)**: Multi-switch (`s1`, `s2`, `s3`) OpenFlow 1.3 Mininet topology over Open vSwitch, connected to a Ryu (`ryu` / `os-ken`) controller with REST-based automated flow blocking/dropping, priority ordering, timeouts, deduplication, and protected server safeguards.
- **Wireshark & Live Flow Extractor (`src/capture/`)**: `tshark`/Scapy packet capture, PCAP archiving, and bidirectional CICIDS2017-aligned flow feature extraction (`Flow Duration`, Fwd/Bwd packet counts, byte/packet rates, packet length stats, inter-arrival times, TCP flags).
- **Live SOC Dashboard (`src/dashboard/`)**: FastAPI + SQLite live dashboard displaying real-time detections, attack categories, confidence scores, active OpenFlow blocks, controller events, and model evaluation metrics.

---

## Project Structure

```text
Finalyear project/
├── artifacts/                  # Saved PyTorch model, scaler, label encoder, selected features
├── data/
│   ├── raw/                    # CICIDS2017 *.pcap_ISCX.csv files
│   └── processed/
├── docs/
│   └── ARCHITECTURE.md         # System architecture & Mininet topology Mermaid diagrams
├── experiments/
│   ├── plots/                  # Accuracy, loss, confusion matrix, SMOTE & per-class F1 plots
│   ├── reports/                # JSON evaluation, classification report, dataset audit
│   └── run_mininet_experiment.py
├── logs/                       # Rotating logs, JSONL events, SQLite telemetry.db
├── pcaps/                      # Wireshark/tshark PCAP captures
├── scripts/
│   ├── train_pipeline.py       # Offline CICIDS2017 preprocessing + SMOTE + CNN-LSTM training
│   ├── live_monitor.py         # Live tshark -> flow extractor -> CNN-LSTM -> Ryu loop
│   └── setup_ubuntu_sdn.sh     # Ubuntu VM provisioning for Mininet, OVS, tshark, Ryu
├── src/
│   ├── config.py
│   ├── data/                   # dataset.py, preprocessing.py
│   ├── features/               # feature_selection.py, smote_balancer.py, sequence_builder.py
│   ├── models/                 # cnn_lstm.py, trainer.py, evaluator.py
│   ├── capture/                # wireshark_capture.py, flow_extractor.py
│   ├── inference/              # detector.py
│   ├── sdn/                    # ryu_controller.py, mininet_topology.py, mitigation_client.py
│   ├── dashboard/              # app.py, telemetry_store.py
│   └── utils/                  # logger.py
├── tests/
│   ├── test_pipeline_and_model.py
│   └── test_capture_and_sdn.py
├── PROJECT_PROGRESS.md
├── requirements.txt
└── requirements-sdn.txt
```

---

## Installation & Setup

### 1. Windows Host (Training, Analysis & Dashboard)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Run automated verification tests:
```powershell
.\.venv\Scripts\pytest.exe -v
```

### 2. CICIDS2017 Dataset Placement
Place the CICIDS2017 `MachineLearningCVE` CSV files (`*.pcap_ISCX.csv`) into `data/raw/`.
- Official UNB portal: https://www.unb.ca/cic/datasets/ids-2017.html
- Or via Kaggle CLI:
  ```powershell
  kaggle datasets download -d cicdataset/cicids2017 -p data/raw --unzip
  ```

### 3. Train & Evaluate Hybrid CNN-LSTM
```powershell
.\.venv\Scripts\python.exe scripts/train_pipeline.py --epochs 25 --batch-size 256 --top-k 30
```

### 4. Ubuntu VM Setup (Mininet, Open vSwitch, Ryu & tshark)
Mininet and Open vSwitch require Linux kernel namespaces and cannot run natively on Windows 11. Inside your VirtualBox Ubuntu VM (with the project directory shared or cloned):
```bash
chmod +x scripts/setup_ubuntu_sdn.sh
./scripts/setup_ubuntu_sdn.sh
```

---

## Execution Workflow (End-to-End SDN Demonstration)

1. **Terminal 1 (Ubuntu VM) — Start Ryu OpenFlow 1.3 Controller:**
   ```bash
   source .venv-sdn/bin/activate
   ryu-manager src/sdn/ryu_controller.py --wsapi-port 8080 --ofp-tcp-listen-port 6653
   # (On Python 3.12+ using os-ken: osken-manager src/sdn/ryu_controller.py --wsapi-port 8080 --ofp-tcp-listen-port 6653)
   ```
2. **Terminal 2 (Ubuntu VM) — Run Controlled Mininet Experiment (or Interactive Topology):**
   ```bash
   sudo .venv-sdn/bin/python experiments/run_mininet_experiment.py
   ```
3. **Terminal 3 — Start Live Dashboard:**
   ```bash
   uvicorn src.dashboard.app:app --host 0.0.0.0 --port 8000
   ```
   Open `http://127.0.0.1:8000` in your browser.

---

## Documented Assumptions & Limitations
- See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for system architecture, network topology diagrams, sequence construction rationale, and CICFlowMeter-to-live-packet mapping details.
- All experimental results, confusion matrices, and mitigation timings are generated strictly from real model runs and Mininet captures without synthetic metric fabrication.

---

## Documentation Index
- [Project Overview](docs/project-overview.md) | [Problem Statement](docs/problem-statement.md) | [Requirements Matrix](docs/requirements.md)
- [System Architecture](docs/ARCHITECTURE.md) | [Implementation Plan](docs/implementation-plan.md) | [Environment Setup](docs/environment-setup.md)
- [Dataset & SMOTE](docs/dataset-documentation.md) | [Data Directory Guide](data/README.md) | [CNN-LSTM Model](docs/model-documentation.md)
- [SDN Environment](docs/sdn-documentation.md) | [Wireshark & SDN Integration](docs/integration-documentation.md)
- [Testing Report](docs/testing-report.md) | [Experimental Results](docs/experimental-results.md) | [Troubleshooting](docs/troubleshooting.md)
- [Project Progress](PROJECT_PROGRESS.md) | [Changelog](CHANGELOG.md)
