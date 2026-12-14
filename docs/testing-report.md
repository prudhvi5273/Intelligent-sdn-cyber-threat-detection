# Testing Report

## Automated Test Suite (`pytest`)
**Command:** `.\.venv\Scripts\python.exe -m pytest -v`  
**Result:** **5 passed, 1 warning in 18.59s** (verified after latest code updates).

| Test Case | File | Verified Behaviors | Result |
| :--- | :--- | :--- | :--- |
| `test_full_ml_pipeline_end_to_end` | `tests/test_pipeline_and_model.py` | CSV cleaning (`Infinity`/`NaN`/dups), leak-free 70/15/15 split, RF+MI feature selection, train-only SMOTE (val/test untouched), flow sequence generation, PyTorch `HybridCNNLSTM` training, checkpoint persistence, confusion matrix & accuracy/loss plots | **PASSED** |
| `test_live_sequence_buffer_rolling_window` | `tests/test_pipeline_and_model.py` | `LiveSequenceBuffer` padding during warm-up and rolling temporal sequence updates | **PASSED** |
| `test_scapy_flow_extraction_and_detector` | `tests/test_capture_and_sdn.py` | Scapy PCAP parsing, bidirectional Fwd/Bwd packet counts & `Flow Duration`, `ThreatDetector` artifact loading & inference, `TelemetryStore` recording | **PASSED** |
| `test_validate_flow_alert_and_dashboard_endpoints` | `tests/test_capture_and_sdn.py` | IP/port/protocol validation in `validate_flow_alert`, invalid IP rejection, FastAPI `/`, `/api/overview`, `/api/detections`, `/api/mitigations` endpoints | **PASSED** |
| `test_tshark_pcap_inspection_and_summary` | `tests/test_capture_and_sdn.py` | Real `TShark 4.6.9` binary invocation, 5-tuple & TCP flag extraction, PCAP statistics summary | **PASSED** |

## Pending Live System Tests (Awaiting Dataset & Ubuntu VM Access)
- Full CICIDS2017 multi-class training & evaluation (`scripts/train_pipeline.py`).
- Mininet + Open vSwitch + Ryu controller end-to-end mitigation experiment (`experiments/run_mininet_experiment.py`).
