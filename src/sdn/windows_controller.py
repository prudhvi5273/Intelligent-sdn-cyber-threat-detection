"""Windows-native & cloud-deployable OpenFlow-style SDN Mitigation Controller.

Exposes the exact same REST API as `src/sdn/ryu_controller.py` on port 8080:
  GET  /ids/status
  GET  /ids/blocked
  POST /ids/mitigate
  POST /ids/unblock

Allows the complete IDS + automated mitigation + live dashboard workflow to run
100% natively on Windows 11 (or in Docker/cloud deployments) without requiring
Ubuntu, VirtualBox, or Mininet.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.config import (
    DEFAULT_DROP_HARD_TIMEOUT,
    DEFAULT_DROP_IDLE_TIMEOUT,
    DEFAULT_DROP_PRIORITY,
    PROTECTED_IPS,
    RYU_REST_PORT,
)
from src.dashboard.telemetry_store import TelemetryStore
from src.utils.logger import append_jsonl_event, get_logger

logger = get_logger("sdn.windows_controller", log_filename="ryu_controller.log")


class WindowsSDNController:
    """Thread-safe OpenFlow-compatible flow-table & mitigation controller for Windows/Cloud."""

    def __init__(self, telemetry: TelemetryStore | None = None) -> None:
        self.datapaths = [1, 2, 3]  # Logical switches s1 (core), s2 (normal), s3 (edge)
        self.active_blocks: Dict[tuple, Dict[str, Any]] = {}
        self.mitigation_count: int = 0
        self.duplicate_skips: int = 0
        self.dropped_packets_simulated: int = 0
        self._lock = threading.Lock()
        self.telemetry = telemetry or TelemetryStore()
        self._log_event(
            "CONTROLLER_START",
            "Windows-native SDN Mitigation Controller initialized (logical switches DPIDs=[1, 2, 3]).",
        )

    def _log_event(self, event_type: str, message: str) -> None:
        logger.info("[%s] %s", event_type, message)
        append_jsonl_event("ryu_events.jsonl", {"event_type": event_type, "message": message})
        try:
            self.telemetry.record_controller_event("windows_sdn_controller", event_type, message)
        except Exception as exc:
            logger.debug("Telemetry write skipped: %s", exc)

    def _prune_expired_blocks(self) -> None:
        now = time.time()
        expired = [k for k, v in self.active_blocks.items() if now >= v["expires_at"]]
        for k in expired:
            del self.active_blocks[k]

    def install_drop_rule(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._prune_expired_blocks()
            src_ip = str(ipaddress.ip_address(str(payload["src_ip"])))
            dst_ip = str(ipaddress.ip_address(str(payload["dst_ip"])))
            protocol = str(payload.get("protocol", "TCP")).upper()
            dst_port = int(payload.get("dst_port", 0))
            priority = int(payload.get("priority", DEFAULT_DROP_PRIORITY))
            idle_timeout = int(payload.get("idle_timeout", DEFAULT_DROP_IDLE_TIMEOUT))
            hard_timeout = int(payload.get("hard_timeout", DEFAULT_DROP_HARD_TIMEOUT))
            attack_category = str(payload.get("attack_category", "Unknown"))
            confidence = float(payload.get("confidence", 0.0))

            if "PORTSCAN" in attack_category.upper():
                dst_port = 0

            if src_ip in PROTECTED_IPS:
                msg = f"Rejected block request for protected server IP {src_ip} -> {dst_ip}"
                self._log_event("MITIGATION_REJECTED", msg)
                return {"status": "rejected", "reason": msg}

            block_key = (src_ip, dst_ip, protocol, dst_port)
            if block_key in self.active_blocks:
                self.duplicate_skips += 1
                self.active_blocks[block_key]["matched_packets"] += 1
                return {
                    "status": "already_blocked",
                    "rule": self.active_blocks[block_key],
                    "duplicate_skips": self.duplicate_skips,
                }

            self.mitigation_count += 1
            now = time.time()
            rule_info = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "dst_port": dst_port,
                "attack_category": attack_category,
                "confidence": confidence,
                "priority": priority,
                "idle_timeout": idle_timeout,
                "hard_timeout": hard_timeout,
                "dpids": list(self.datapaths),
                "matched_packets": 1,
                "installed_at": now,
                "expires_at": now + (hard_timeout if hard_timeout > 0 else 3600),
            }
            self.active_blocks[block_key] = rule_info
            self._log_event(
                "FLOW_BLOCKED",
                f"Installed DROP rule ({src_ip} -> {dst_ip} {protocol}:{dst_port}) "
                f"for {attack_category} (conf={confidence:.2f}) on DPIDs={self.datapaths}",
            )
            return {"status": "blocked", "rule": rule_info}

    def remove_drop_rule(self, src_ip: str, dst_ip: str, protocol: str = "TCP", dst_port: int = 0) -> Dict[str, Any]:
        with self._lock:
            block_key = (src_ip, dst_ip, protocol.upper(), int(dst_port))
            removed = self.active_blocks.pop(block_key, None)
            self._log_event("FLOW_UNBLOCKED", f"Removed DROP rule for {block_key}")
            return {"status": "unblocked", "removed": removed is not None}

    def get_status_dict(self) -> Dict[str, Any]:
        with self._lock:
            self._prune_expired_blocks()
            return {
                "controller": "Windows-Native SDN Flow Controller",
                "connected_dpids": list(self.datapaths),
                "packet_in_count": self.mitigation_count + self.duplicate_skips,
                "mitigation_count": self.mitigation_count,
                "duplicate_skips": self.duplicate_skips,
                "active_blocked_count": len(self.active_blocks),
                "active_blocks": list(self.active_blocks.values()),
            }

    def get_blocked_dict(self) -> Dict[str, Any]:
        with self._lock:
            self._prune_expired_blocks()
            return {"blocked_flows": list(self.active_blocks.values())}

    def handle_mitigate_request(self, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        required = ("src_ip", "dst_ip", "attack_category")
        missing = [k for k in required if k not in payload]
        if missing:
            return 400, {"error": f"Missing required fields: {missing}"}
        try:
            result = self.install_drop_rule(payload)
            status_code = 200 if result["status"] in ("blocked", "already_blocked") else 400
            return status_code, result
        except Exception as exc:
            return 400, {"error": str(exc)}

    def handle_unblock_request(self, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        try:
            res = self.remove_drop_rule(
                src_ip=str(payload["src_ip"]),
                dst_ip=str(payload["dst_ip"]),
                protocol=str(payload.get("protocol", "TCP")),
                dst_port=int(payload.get("dst_port", 0)),
            )
            return 200, res
        except Exception as exc:
            return 400, {"error": str(exc)}


def start_rest_server(
    controller: WindowsSDNController,
    host: str = "127.0.0.1",
    port: int = RYU_REST_PORT,
) -> ThreadingHTTPServer:
    """Start the mitigation REST server in a background daemon thread."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            logger.debug("REST " + fmt, *args)

        def _send_json(self, code: int, data: Dict[str, Any]) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/ids/status":
                self._send_json(200, controller.get_status_dict())
            elif self.path == "/ids/blocked":
                self._send_json(200, controller.get_blocked_dict())
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except ValueError:
                self._send_json(400, {"error": "Invalid JSON"})
                return

            if self.path == "/ids/mitigate":
                code, body = controller.handle_mitigate_request(payload)
                self._send_json(code, body)
            elif self.path == "/ids/unblock":
                code, body = controller.handle_unblock_request(payload)
                self._send_json(code, body)
            else:
                self._send_json(404, {"error": "Not found"})

    server = ThreadingHTTPServer((host, port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    logger.info("Windows SDN REST API listening on http://%s:%d", host, port)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Start Windows-Native SDN Mitigation Controller")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.getenv("RYU_REST_PORT", str(RYU_REST_PORT))))
    args = parser.parse_args()

    ctrl = WindowsSDNController()
    server = start_rest_server(ctrl, host=args.host, port=args.port)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
