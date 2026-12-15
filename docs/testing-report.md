# Testing Report

## 1. Automated Test Suite (`pytest`)
**Command:** `.\.venv\Scripts\python.exe -m pytest -v`  
**Result:** **5 passed, 1 warning in 100.73s** (re-verified after SDN script & Ryu controller updates).

| Test Case | File | Verified Behaviors | Result |
| :--- | :--- | :--- | :--- |
| `test_full_ml_pipeline_end_to_end` | `tests/test_pipeline_and_model.py` | CSV cleaning (`Infinity`/`NaN`/dups), leak-free 70/15/15 split, RF+MI feature selection, train-only SMOTE (val/test untouched), flow sequence generation, PyTorch `HybridCNNLSTM` training, checkpoint persistence, confusion matrix & accuracy/loss plots | **PASSED** |
| `test_live_sequence_buffer_rolling_window` | `tests/test_pipeline_and_model.py` | `LiveSequenceBuffer` padding during warm-up and rolling temporal sequence updates | **PASSED** |
| `test_scapy_flow_extraction_and_detector` | `tests/test_capture_and_sdn.py` | Scapy PCAP parsing, bidirectional Fwd/Bwd packet counts & `Flow Duration`, `ThreatDetector` artifact loading & inference, `TelemetryStore` recording | **PASSED** |
| `test_validate_flow_alert_and_dashboard_endpoints` | `tests/test_capture_and_sdn.py` | IP/port/protocol validation in `validate_flow_alert`, invalid IP rejection, FastAPI `/`, `/api/overview`, `/api/detections`, `/api/mitigations` endpoints | **PASSED** |
| `test_tshark_pcap_inspection_and_summary` | `tests/test_capture_and_sdn.py` | Real `TShark 4.6.9` binary invocation, 5-tuple & TCP flag extraction, PCAP statistics summary | **PASSED** |

## 2. Full CICIDS2017 Training, Real-Model Inference & Dashboard Verification
- **Full CICIDS2017 Training (`scripts/train_pipeline.py`):** **PASSED** (`2,497,980` rows, `15` classes, `30` selected features, `Test Accuracy=0.999133`, `Macro F1=0.896612`, `Weighted F1=0.999227`).
- **Real Checkpoint Inference (`ThreatDetector`):** Loaded `artifacts/cnn_lstm_model.pt` (`features=30`, `seq_len=5`, `classes=15`) and inferred extracted PCAP flows (`5.839 ms` latency).
- **Dashboard API (`src/dashboard/app.py`):** Verified `GET /`, `GET /api/overview`, and `GET /api/model-evaluation` return `HTTP 200` with real `accuracy=0.999133` and `classes=15`.
- **SDN Syntax Check (`py_compile`):** Verified `src/sdn/ryu_controller.py`, `src/sdn/mininet_topology.py`, and `experiments/run_mininet_experiment.py`.

## 3. Pending Live System Test (Awaiting Ubuntu VM Guest Access)
- Mininet + Open vSwitch + Ryu controller end-to-end mitigation experiment (`experiments/run_mininet_experiment.py`) inside the running VirtualBox `"ubuntu"` VM (requires guest login + `openssh-server` or direct VM terminal execution).
