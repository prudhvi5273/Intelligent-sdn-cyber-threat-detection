# Project Overview

**Project Title:** Intelligent Cyber Threat Detection and Automated Prevention in Network Environments

## Research Abstract Summary
Traditional signature-based intrusion detection systems struggle against evolving multi-vector cyber threats. Deep learning models—specifically hybrid **CNN-LSTM** architectures—can extract spatial feature interactions and learn temporal traffic patterns across consecutive network flows. However, many academic studies stop at binary classification (`BENIGN` vs `ATTACK`) on static datasets without integrating live packet capture or automated network enforcement.

This project bridges that gap by training a **multi-class PyTorch Hybrid CNN-LSTM** classifier on the **CICIDS2017** dataset (with leak-free splitting, feature selection, and training-only SMOTE balancing) and integrating it with a **Software-Defined Networking (SDN)** testbed built on **Mininet**, **Open vSwitch (OVS)**, **Ryu OpenFlow 1.3 Controller**, and **Wireshark (`tshark`)** for real-time flow inspection, attack identification, and automated OpenFlow flow blocking/dropping.

## Objectives
1. Implement reproducible, leak-free CICIDS2017 multi-class data cleaning, feature selection, and SMOTE balancing.
2. Design and train a Hybrid CNN-LSTM model over genuine multi-flow temporal sequences.
3. Construct an isolated Mininet + Open vSwitch SDN topology managed by a custom Ryu OpenFlow 1.3 controller.
4. Capture traffic via Wireshark/`tshark` and extract CICIDS2017-aligned bidirectional flow statistics.
5. Connect live CNN-LSTM predictions to Ryu over a validated REST API to dynamically install OpenFlow `DROP` rules against malicious flows while preserving normal traffic.
6. Provide a live FastAPI + SQLite SOC dashboard backed strictly by real system telemetry.

## Technology Stack
| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| Deep Learning | PyTorch (`HybridCNNLSTM`) | Native Python 3.13 support, flexible 1D-CNN + LSTM temporal blocks |
| ML / Balancing | `scikit-learn`, `imbalanced-learn` (SMOTE) | Leak-free `StandardScaler`, RF+MI feature selection, train-only SMOTE |
| Packet Capture | Wireshark / `tshark`, Scapy | Live OVS interface capture, PCAP archival, 5-tuple bidirectional flow stats |
| SDN Control Plane | Ryu (`ryu` / `os-ken`), OpenFlow 1.3 | Dynamic switch flow-table management and REST mitigation endpoints |
| SDN Data Plane | Mininet + Open vSwitch (Ubuntu VM) | Isolated multi-switch/multi-host virtual network testbed |
| Dashboard & API | FastAPI, Uvicorn, SQLite | Real-time telemetry persistence and web monitoring |
