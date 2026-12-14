# System Architecture & Network Topology

## 1. End-to-End System Architecture

```mermaid
flowchart TB
    subgraph Offline["Offline Training Pipeline (CICIDS2017)"]
        D1["CICIDS2017 CSVs"] --> D2["Cleaning & Deduplication<br/>(NaN / Inf / Zero-Var Removal)"]
        D2 --> D3["Stratified Split (70/15/15)<br/>Zero Data Leakage"]
        D3 --> D4["Feature Selection<br/>(Random Forest + Mutual Info)"]
        D4 --> D5["StandardScaler Fit (Train Only)"]
        D5 --> D6["SMOTE Balancing (Train Only)"]
        D6 --> D7["Temporal Flow Sequence Builder<br/>(N, seq_len, F)"]
        D7 --> D8["Hybrid CNN-LSTM Training & Evaluation"]
        D8 --> D9["Saved Artifacts<br/>(Model, Scaler, Encoder, Feature List)"]
    end

    subgraph SDN["Mininet + Open vSwitch + Ryu SDN Testbed (Ubuntu)"]
        N1["Mininet Hosts (h1, h2 Normal; h3 Attack; h4 Server)"] --> N2["Open vSwitch Switches (s1, s2, s3)<br/>OpenFlow 1.3"]
        N2 <-->|"OpenFlow 6653"| N3["Ryu SDN Controller<br/>+ REST Mitigation API (8080)"]
        N2 -->|"Live Interface Capture"| N4["Wireshark / tshark PCAP Capture"]
    end

    subgraph Runtime["Real-Time Detection & Mitigation Loop"]
        N4 --> R1["Bidirectional Flow Feature Extractor<br/>(CICIDS2017-compatible)"]
        R1 --> R2["Saved Scaler + Feature Alignment"]
        R2 --> R3["Rolling LiveSequenceBuffer"]
        R3 --> R4["Hybrid CNN-LSTM Inference"]
        R4 -->|"BENIGN"| R5["Allow Normal Traffic"]
        R4 -->|"Attack Class + Confidence"| R6["MitigationClient POST /ids/mitigate"]
        R6 --> N3
        N3 -->|"OFPFlowMod DROP Rule (Priority 100)"| N2
        R4 --> DB["SQLite Telemetry + JSONL Logs"]
        N3 --> DB
        DB --> UI["FastAPI Live SOC Dashboard (:8000)"]
    end
```

## 2. Mininet SDN Network Topology

```mermaid
flowchart TD
    RYU["Ryu OpenFlow 1.3 Controller<br/>127.0.0.1:6653 | REST :8080"]
    S1["OVS Switch s1 (Core / DPID 1)"]
    S2["OVS Switch s2 (Normal Access / DPID 2)"]
    S3["OVS Switch s3 (Test / Attack Access / DPID 3)"]

    H4["h4: Target Server<br/>10.0.0.100/24"]
    H1["h1: Normal Client 1<br/>10.0.0.1/24"]
    H2["h2: Normal Client 2<br/>10.0.0.2/24"]
    H3["h3: Controlled Attack Host<br/>10.0.0.3/24"]

    RYU --- S1
    RYU --- S2
    RYU --- S3
    S1 ---|"s1-eth1 (100 Mbps)"| H4
    S1 ---|"100 Mbps, 2ms"| S2
    S1 ---|"100 Mbps, 2ms"| S3
    S2 ---|"50 Mbps, 2ms"| H1
    S2 ---|"50 Mbps, 2ms"| H2
    S3 ---|"50 Mbps, 2ms"| H3
```

## 3. Temporal Sequence Design Rationale

Rather than arbitrarily reshaping a single tabular flow row of `F` features into `(seq_len, F/seq_len)`—which fabricates fake spatial adjacency as time—our `HybridCNNLSTM` operates over genuine multi-flow sequences `(batch, seq_len, F)`:
1. **1D-CNN per time step** extracts local feature-interaction embeddings from each complete flow vector.
2. **LSTM layers** process the ordered sequence of `seq_len=5` consecutive flows to capture inter-flow temporal bursts, packet-rate escalation, and inter-arrival cadence.
3. During live SDN operation, `LiveSequenceBuffer` maintains rolling `(src_ip, dst_ip)` flow windows.

## 4. Documented Feature Extraction Assumptions & Limitations

1. **CICFlowMeter vs Live Scapy/tshark**: CICIDS2017 features are defined in microseconds; `src/capture/flow_extractor.py` converts all timestamps and active/idle intervals (`5,000,000 us` threshold) to microseconds to match CICIDS2017 units.
2. **Bulk Transfer Features**: `Fwd/Bwd Avg Bytes/Bulk`, `Packets/Bulk`, and `Bulk Rate` are set to `0.0` (these columns are near-zero variance in CICIDS2017 and are normally pruned by zero-variance removal or low feature importance).
3. **Single-Packet / Incomplete Flows**: When `Flow Duration == 0` (e.g., an unanswered SYN probe), rate calculations clamp duration to `1e-6 s` (1 microsecond) to prevent division-by-zero `inf`/`NaN` values.
