"""Validated REST client communicating IDS detections to the Ryu SDN controller."""

from __future__ import annotations

import ipaddress
import time
from typing import Any, Dict, Optional

import requests

from src.config import (
    DEFAULT_DROP_HARD_TIMEOUT,
    DEFAULT_DROP_IDLE_TIMEOUT,
    DEFAULT_DROP_PRIORITY,
    MITIGATION_BASE_URL,
)
from src.utils.logger import append_jsonl_event, get_logger

logger = get_logger("sdn.mitigation_client")


def validate_flow_alert(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate detection payload fields before dispatching an OpenFlow mitigation request."""
    src_ip = str(ipaddress.ip_address(str(payload["src_ip"])))
    dst_ip = str(ipaddress.ip_address(str(payload["dst_ip"])))
    proto = str(payload.get("protocol", "TCP")).upper()
    if proto not in {"TCP", "UDP", "ICMP", "IP"}:
        proto = "IP"

    dst_port = int(payload.get("dst_port", 0))
    if not (0 <= dst_port <= 65535):
        raise ValueError(f"Invalid dst_port: {dst_port}")

    confidence = float(payload.get("confidence", 0.0))
    if not (0.0 <= confidence <= 1.0):
        raise ValueError(f"Invalid confidence: {confidence}")

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": int(payload.get("src_port", 0)),
        "dst_port": dst_port,
        "protocol": proto,
        "attack_category": str(payload["attack_category"]),
        "confidence": round(confidence, 4),
        "action": str(payload.get("action", "DROP")).upper(),
        "priority": int(payload.get("priority", DEFAULT_DROP_PRIORITY)),
        "idle_timeout": int(payload.get("idle_timeout", DEFAULT_DROP_IDLE_TIMEOUT)),
        "hard_timeout": int(payload.get("hard_timeout", DEFAULT_DROP_HARD_TIMEOUT)),
    }


class MitigationClient:
    """Communicates detection alerts to Ryu's REST API with latency tracking and error handling."""

    def __init__(self, base_url: str = MITIGATION_BASE_URL, timeout_sec: float = 3.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec

    def send_mitigation(self, alert_payload: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and POST a malicious flow mitigation request to the Ryu controller."""
        validated = validate_flow_alert(alert_payload)
        t0 = time.perf_counter()
        try:
            resp = requests.post(
                f"{self.base_url}/ids/mitigate",
                json=validated,
                timeout=self.timeout_sec,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"raw": resp.text}
            ok = 200 <= resp.status_code < 300
            result = {
                "success": ok,
                "status": body.get("status", "blocked" if ok else "failed"),
                "http_status": resp.status_code,
                "response_time_ms": round(elapsed_ms, 3),
                "controller_response": body,
            }
        except requests.RequestException as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            logger.error("Failed to reach Ryu controller at %s: %s", self.base_url, exc)
            result = {
                "success": False,
                "status": "failed",
                "http_status": 0,
                "response_time_ms": round(elapsed_ms, 3),
                "controller_response": {"error": str(exc)},
            }

        append_jsonl_event("mitigation_client.jsonl", {"request": validated, "result": result})
        return result

    def get_controller_status(self) -> Optional[Dict[str, Any]]:
        """Query live Ryu/Windows SDN controller status and active OpenFlow blocks."""
        try:
            resp = requests.get(f"{self.base_url}/ids/status", timeout=self.timeout_sec)
            if resp.ok:
                return resp.json()
        except requests.RequestException:
            return None
        return None

    def unblock_flow(self, src_ip: str, dst_ip: str, protocol: str = "TCP", dst_port: int = 0) -> Dict[str, Any]:
        """Request removal of an active DROP rule from the SDN controller."""
        try:
            resp = requests.post(
                f"{self.base_url}/ids/unblock",
                json={
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "protocol": protocol.upper(),
                    "dst_port": int(dst_port),
                },
                timeout=self.timeout_sec,
            )
            return resp.json()
        except requests.RequestException as exc:
            return {"status": "failed", "error": str(exc)}
