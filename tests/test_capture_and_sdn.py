"""Tests for Scapy PCAP/flow feature extraction, ThreatDetector inference, MitigationClient, and Dashboard API."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

import joblib
import numpy as np
import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.utils import wrpcap
from sklearn.preprocessing import LabelEncoder, StandardScaler

from src.capture.flow_extractor import align_flow_features, extract_flows_from_pcap
from src.dashboard.app import app
from src.dashboard.telemetry_store import TelemetryStore
from src.inference.detector import ThreatDetector
from src.models.cnn_lstm import HybridCNNLSTM
from src.sdn.mitigation_client import MitigationClient, validate_flow_alert


class _StubMitigationClient(MitigationClient):
    def __init__(self) -> None:
        super().__init__(base_url="http://127.0.0.1:8080")
        self.sent_alerts = []

    def send_mitigation(self, alert_payload: Dict) -> Dict:
        validated = validate_flow_alert(alert_payload)
        self.sent_alerts.append(validated)
        return {
            "success": True,
            "status": "blocked",
            "http_status": 200,
            "response_time_ms": 1.25,
            "controller_response": {"status": "blocked", "rule": validated},
        }


def test_scapy_flow_extraction_and_detector(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    pkts = []
    for i in range(6):
        pkt = IP(src="10.0.0.3", dst="10.0.0.100") / TCP(sport=5000 + i, dport=80, flags="S", window=64240)
        pkt.time = 1000.0 + i * 0.01
        pkts.append(pkt)
    # Reply packet on flow 0
    reply = IP(src="10.0.0.100", dst="10.0.0.3") / TCP(sport=80, dport=5000, flags="SA", window=65535)
    reply.time = 1000.005
    pkts.append(reply)
    wrpcap(str(pcap_path), pkts)

    flows = extract_flows_from_pcap(pcap_path)
    assert len(flows) == 6
    assert flows[0].features["Total Fwd Packets"] == 1.0
    assert flows[0].features["Total Backward Packets"] == 1.0
    assert flows[0].features["Flow Duration"] > 0.0

    # Prepare minimal trained model artifacts to verify real ThreatDetector loading + inference
    selected = [
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Packet Length Mean",
        "SYN Flag Count",
        "Destination Port",
    ]
    vec = align_flow_features(flows[0], selected)
    assert vec.shape == (8,)

    import torch

    scaler = StandardScaler().fit(np.random.randn(20, 8).astype(np.float32))
    le = LabelEncoder().fit(["BENIGN", "DDoS"])
    model = HybridCNNLSTM(num_features=8, num_classes=2)

    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    joblib.dump(scaler, artifacts / "feature_scaler.joblib")
    joblib.dump(le, artifacts / "label_encoder.joblib")
    (artifacts / "selected_features.json").write_text(
        f'{{"selected_features": {json_list(selected)}}}',
        encoding="utf-8",
    )
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "num_features": 8,
            "num_classes": 2,
            "seq_len": 3,
            "class_names": list(le.classes_),
            "selected_features": selected,
        },
        artifacts / "cnn_lstm_model.pt",
    )

    store = TelemetryStore(db_path=tmp_path / "telemetry.db")
    stub_client = _StubMitigationClient()
    detector = ThreatDetector(
        model_path=artifacts / "cnn_lstm_model.pt",
        scaler_path=artifacts / "feature_scaler.joblib",
        label_encoder_path=artifacts / "label_encoder.joblib",
        selected_features_path=artifacts / "selected_features.json",
        mitigation_client=stub_client,
        telemetry_store=store,
        confidence_threshold=0.0,
    )
    results = detector.evaluate_flows(flows)
    assert len(results) == 6
    assert store.get_summary_stats()["total_flows_analyzed"] == 6


def json_list(items: list[str]) -> str:
    import json
    return json.dumps(items)


def test_validate_flow_alert_and_dashboard_endpoints() -> None:
    validated = validate_flow_alert(
        {
            "src_ip": "10.0.0.3",
            "dst_ip": "10.0.0.100",
            "dst_port": 80,
            "protocol": "tcp",
            "attack_category": "DDoS",
            "confidence": 0.96,
        }
    )
    assert validated["protocol"] == "TCP"
    with pytest.raises(ValueError):
        validate_flow_alert(
            {
                "src_ip": "not-an-ip",
                "dst_ip": "10.0.0.100",
                "attack_category": "DDoS",
            }
        )

    client = TestClient(app)
    assert client.get("/").status_code == 200
    assert client.get("/api/overview").status_code == 200
    assert client.get("/api/detections").status_code == 200
    assert client.get("/api/mitigations").status_code == 200
    assert client.get("/api/interfaces").status_code == 200


def test_windows_sdn_controller_and_demo_endpoints() -> None:
    from src.sdn.windows_controller import WindowsSDNController

    ctrl = WindowsSDNController()
    res = ctrl.install_drop_rule(
        {
            "src_ip": "10.0.0.3",
            "dst_ip": "10.0.0.100",
            "dst_port": 80,
            "protocol": "TCP",
            "attack_category": "FTP-Patator",
            "confidence": 0.99,
        }
    )
    assert res["status"] == "blocked"
    assert ctrl.get_status_dict()["active_blocked_count"] == 1
    unblock = ctrl.remove_drop_rule("10.0.0.3", "10.0.0.100", "TCP", 80)
    assert unblock["removed"] is True

    with TestClient(app) as client:
        assert client.get("/api/overview").status_code == 200
        if Path("experiments/plots/confusion_matrix.png").exists():
            assert client.get("/api/plots/confusion_matrix.png").status_code == 200


def test_tshark_pcap_inspection_and_summary(tmp_path: Path) -> None:
    from src.capture.wireshark_capture import find_tshark_binary, inspect_pcap_packets, summarize_pcap_stats

    try:
        find_tshark_binary()
    except FileNotFoundError:
        pytest.skip("tshark binary not installed in this environment")

    pcap_path = tmp_path / "tshark_verify.pcap"
    pkt1 = IP(src="10.0.0.1", dst="10.0.0.100") / TCP(sport=12345, dport=80, flags="S")
    pkt1.time = 2000.0
    pkt2 = IP(src="10.0.0.100", dst="10.0.0.1") / TCP(sport=80, dport=12345, flags="SA")
    pkt2.time = 2000.05
    wrpcap(str(pcap_path), [pkt1, pkt2])

    summaries = inspect_pcap_packets(pcap_path)
    assert len(summaries) == 2
    assert summaries[0].src_ip == "10.0.0.1"
    assert summaries[0].dst_ip == "10.0.0.100"
    assert summaries[0].protocol == "TCP"
    assert summaries[0].dst_port == 80

    stats = summarize_pcap_stats(pcap_path)
    assert stats["packet_count"] == 2
    assert stats["protocol_counts"]["TCP"] == 2
