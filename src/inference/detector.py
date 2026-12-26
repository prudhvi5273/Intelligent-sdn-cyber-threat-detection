"""Real-time Hybrid CNN-LSTM inference engine with saved preprocessing & automated SDN dispatch."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import torch

from src.capture.flow_extractor import FlowRecord, align_flow_features
from src.config import (
    ARTIFACTS_DIR,
    CONFIDENCE_THRESHOLD,
    LABEL_ENCODER_PATH,
    MODEL_PATH,
    SCALER_PATH,
    SELECTED_FEATURES_PATH,
    WEB_ATTACK_MITIGATION_THRESHOLD,
)
from src.dashboard.telemetry_store import TelemetryStore
from src.features.sequence_builder import LiveSequenceBuffer
from src.models.cnn_lstm import HybridCNNLSTM
from src.sdn.mitigation_client import MitigationClient
from src.utils.logger import append_jsonl_event, get_logger

logger = get_logger("inference.detector")


class ThreatDetector:
    """Loads pre-trained CNN-LSTM artifacts and classifies live/PCAP network flows."""

    def __init__(
        self,
        model_path: Path = MODEL_PATH,
        scaler_path: Path = SCALER_PATH,
        label_encoder_path: Path = LABEL_ENCODER_PATH,
        selected_features_path: Path = SELECTED_FEATURES_PATH,
        mitigation_client: Optional[MitigationClient] = None,
        telemetry_store: Optional[TelemetryStore] = None,
        confidence_threshold: float = CONFIDENCE_THRESHOLD,
        auto_mitigate: bool = True,
    ) -> None:
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.confidence_threshold = confidence_threshold
        self.auto_mitigate = auto_mitigate
        self.mitigation_client = mitigation_client or MitigationClient()
        self.telemetry_store = telemetry_store or TelemetryStore()

        if not model_path.exists():
            raise FileNotFoundError(f"Trained CNN-LSTM checkpoint not found: {model_path}")

        self.scaler = joblib.load(scaler_path)
        self.label_encoder = joblib.load(label_encoder_path)

        feat_meta = json.loads(selected_features_path.read_text(encoding="utf-8"))
        self.selected_features: List[str] = list(feat_meta["selected_features"])

        ckpt = torch.load(model_path, map_location=self.device, weights_only=False)
        self.seq_len = int(ckpt["seq_len"])
        self.class_names: List[str] = list(ckpt["class_names"])

        self.model = HybridCNNLSTM(
            num_features=int(ckpt["num_features"]),
            num_classes=int(ckpt["num_classes"]),
        ).to(self.device)
        self.model.load_state_dict(ckpt["model_state_dict"])
        self.model.eval()

        self.sequence_buffer = LiveSequenceBuffer(seq_len=self.seq_len)
        logger.info(
            "Loaded ThreatDetector (features=%d, seq_len=%d, classes=%d)",
            len(self.selected_features),
            self.seq_len,
            len(self.class_names),
        )

    def predict_flow(self, flow: FlowRecord) -> Dict[str, Any]:
        """Preprocess a single extracted FlowRecord, push into temporal buffer, infer, and mitigate if malicious."""
        t0 = time.perf_counter()
        raw_vec = align_flow_features(flow, self.selected_features)
        scaled_vec = self.scaler.transform(raw_vec.reshape(1, -1)).astype(np.float32)[0]
        seq_tensor_np = self.sequence_buffer.push_and_build(flow.src_ip, flow.dst_ip, scaled_vec)

        x_tensor = torch.from_numpy(seq_tensor_np).unsqueeze(0).to(self.device)
        with torch.no_grad():
            logits = self.model(x_tensor)
            probs = torch.softmax(logits, dim=1).cpu().numpy()[0]

        pred_idx = int(np.argmax(probs))
        confidence = float(probs[pred_idx])
        predicted_class = str(self.class_names[pred_idx])
        is_normal = predicted_class.strip().upper() == "BENIGN"
        effective_threshold = (
            max(self.confidence_threshold, WEB_ATTACK_MITIGATION_THRESHOLD)
            if "WEB ATTACK" in predicted_class.upper()
            else self.confidence_threshold
        )
        is_malicious = (not is_normal) and (confidence >= effective_threshold)

        inference_latency_ms = (time.perf_counter() - t0) * 1000.0
        if is_normal:
            mitigation_status = "allowed_normal"
        elif not is_malicious:
            mitigation_status = "monitored_below_threshold"
        else:
            mitigation_status = "pending"
        mitigation_latency_ms = 0.0
        mitigation_details: Optional[Dict[str, Any]] = None

        if is_malicious and self.auto_mitigate:
            mit_res = self.mitigation_client.send_mitigation(
                {
                    "src_ip": flow.src_ip,
                    "dst_ip": flow.dst_ip,
                    "src_port": flow.src_port,
                    "dst_port": flow.dst_port,
                    "protocol": flow.protocol,
                    "attack_category": predicted_class,
                    "confidence": confidence,
                    "action": "DROP",
                }
            )
            mitigation_status = str(mit_res["status"])
            mitigation_latency_ms = float(mit_res["response_time_ms"])
            mitigation_details = mit_res

            self.telemetry_store.record_mitigation(
                {
                    "src_ip": flow.src_ip,
                    "dst_ip": flow.dst_ip,
                    "protocol": flow.protocol,
                    "dst_port": flow.dst_port,
                    "attack_category": predicted_class,
                    "confidence": confidence,
                    "action": "DROP",
                    "status": mitigation_status,
                    "response_time_ms": mitigation_latency_ms,
                    "details": json.dumps(mit_res.get("controller_response", {})),
                }
            )

        detection_result = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "predicted_class": predicted_class,
            "classification": "NORMAL" if not is_malicious else "MALICIOUS",
            "is_malicious": is_malicious,
            "confidence": round(confidence, 4),
            "inference_latency_ms": round(inference_latency_ms, 3),
            "mitigation_status": mitigation_status,
            "mitigation_latency_ms": round(mitigation_latency_ms, 3),
            "mitigation_details": mitigation_details,
        }

        self.telemetry_store.record_detection(detection_result)
        append_jsonl_event("detections.jsonl", detection_result)
        return detection_result

    def evaluate_flows(self, flows: List[FlowRecord]) -> List[Dict[str, Any]]:
        """Run sequential detection + automated mitigation across an ordered list of extracted flows."""
        return [self.predict_flow(flow) for flow in flows]
