# Problem Statement

## Background
Modern enterprise and campus networks face high-frequency, multi-stage cyber attacks including Distributed Denial-of-Service (DDoS), Port Scanning, Brute-Force authentication probes, Botnets, and Web Attacks. Traditional signature-based Intrusion Detection Systems (IDS) rely on static rules and packet signatures, causing two major operational weaknesses:
1. Inability to generalize to modified or multi-step temporal traffic behaviors.
2. Passive alerting without automated network-level containment.

## Research Gaps Addressed
1. **Binary Over-Simplification:** Reducing intrusion detection to `Normal` vs `Attack` hides actionable attack categories (e.g., `DDoS` vs `PortScan` vs `Web Attack - Brute Force`).
2. **Data Leakage & Arbitrary Reshaping:** Applying SMOTE or scalers before train/test splitting leaks test distributions into training; arbitrarily reshaping 1D tabular rows into fake 2D time steps fabricates non-existent temporal dependencies.
3. **Disconnected Evaluation:** Static CSV accuracy does not validate whether live packet captures can be mapped to compatible flow features and enforced dynamically on switches.
4. **Manual Mitigation Delay:** Without programmatic SDN control, malicious flows continue saturating network links even after detection.

## Proposed Solution
An end-to-end closed-loop SDN intrusion prevention framework combining:
- Leak-free multi-class **CICIDS2017** preprocessing, feature selection, and training-only **SMOTE**.
- A **PyTorch Hybrid CNN-LSTM** operating over ordered consecutive flow sequences.
- **Wireshark/`tshark`** live packet capture and CICIDS2017-compatible flow feature computation.
- A **Ryu OpenFlow 1.3** controller that validates detection alerts over REST and installs scoped `DROP` rules on **Open vSwitch** switches in **Mininet** without disrupting legitimate hosts.
