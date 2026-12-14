# System Requirements & Completion Matrix

| ID | Requirement Category | Detailed Requirement | Implementing Module(s) | Status |
| :--- | :--- | :--- | :--- | :--- |
| R1 | Dataset & Cleaning | CICIDS2017 multi-file loading, whitespace/label normalization, `NaN`/`Inf`/duplicate removal | `src/data/dataset.py` | Code Complete (Awaiting CSVs) |
| R2 | Leak-Free Splitting | Stratified 70/15/15 split prior to feature selection, scaling, or SMOTE | `src/data/preprocessing.py` | Complete & Tested |
| R3 | Feature Selection | Train-only RF + Mutual Information ranking; save exact ordered feature list | `src/features/feature_selection.py` | Complete & Tested |
| R4 | Class Balancing | Train-only SMOTE with before/after distribution report & chart | `src/features/smote_balancer.py` | Complete & Tested |
| R5 | Hybrid CNN-LSTM | PyTorch 1D-CNN + LSTM over temporal flow windows; multi-class output | `src/models/cnn_lstm.py`, `src/features/sequence_builder.py` | Complete & Tested |
| R6 | Training & Evaluation | Accuracy, Precision, Recall, F1, Confusion Matrix, Accuracy/Loss graphs, fit check | `src/models/trainer.py`, `src/models/evaluator.py` | Complete & Tested |
| R7 | SDN Testbed | Multi-switch Mininet + Open vSwitch topology connected to Ryu OpenFlow 1.3 | `src/sdn/mininet_topology.py`, `src/sdn/ryu_controller.py` | Code Complete (Awaiting Ubuntu VM) |
| R8 | Wireshark Capture | `tshark` PCAP capture, 5-tuple inspection, and CICIDS-compatible flow extraction | `src/capture/wireshark_capture.py`, `src/capture/flow_extractor.py` | Complete & Tested |
| R9 | Model-SDN Integration | Real-time inference loading saved artifacts & dispatching REST alerts to Ryu | `src/inference/detector.py`, `src/sdn/mitigation_client.py` | Complete & Unit Tested |
| R10 | Automated Mitigation | Dynamic OpenFlow `DROP` rules with timeouts, priority, deduplication & IP guard | `src/sdn/ryu_controller.py` | Code Complete (Awaiting Live SDN Run) |
| R11 | Live Dashboard | FastAPI + SQLite dashboard displaying real detections, blocks, logs & metrics | `src/dashboard/app.py`, `src/dashboard/telemetry_store.py` | Complete & API Tested |
| R12 | End-to-End Evaluation | Controlled Mininet normal vs attack experiments, latency & continuity checks | `experiments/run_mininet_experiment.py` | Ready (Awaiting Dataset + VM) |
