# Wireshark Capture & CNN-LSTM-SDN Integration Documentation

## Capture & Flow Extraction (`src/capture/`)
1. **Packet Capture (`wireshark_capture.py`):** Invokes `tshark` on OVS interfaces (e.g., `s1-eth1`) to record raw `.pcap` files and extract 5-tuple, protocol, frame length, epoch timestamp, and TCP flags.
2. **Bidirectional Flow Extraction (`flow_extractor.py`):**
   - Groups packets into canonical bidirectional 5-tuple flows (120s timeout).
   - Computes CICIDS2017-aligned metrics in microseconds: `Flow Duration`, `Total Fwd/Backward Packets`, `Flow Bytes/s`, `Flow Packets/s`, `Packet Length Mean/Std/Variance`, `Flow/Fwd/Bwd IAT` statistics, `SYN/ACK/FIN/RST/PSH/URG` flag counts, `Init_Win_bytes`, and `Active/Idle` intervals.
   - Clamps single-packet zero-duration flows to `1e-6 s` for finite rate calculation; sets unobservable bulk-burst counters to `0.0` (documented limitation).

## Real-Time Detection -> Mitigation Loop (`src/inference/detector.py`, `src/sdn/mitigation_client.py`)
1. Loads saved `cnn_lstm_model.pt`, `feature_scaler.joblib`, `label_encoder.joblib`, and `selected_features.json` (never retrains during inference).
2. Aligns extracted flow dictionary to exact training feature order (`align_flow_features`) and scales via saved `StandardScaler`.
3. Pushes scaled vector into `LiveSequenceBuffer` for `(src_ip, dst_ip)` and runs PyTorch inference.
4. Logs every classification (`NORMAL` or attack category + confidence + latency) to SQLite `logs/telemetry.db` and `logs/detections.jsonl`.
5. When `predicted_class != "BENIGN"` and `confidence >= CONFIDENCE_THRESHOLD` (`0.65`), `MitigationClient` validates IPs/ports/protocol and sends `POST /ids/mitigate` to the Ryu controller.
