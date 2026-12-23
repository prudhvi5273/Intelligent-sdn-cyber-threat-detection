"""Controlled end-to-end Mininet + OVS + Ryu + tshark + CNN-LSTM evaluation experiment.

Run inside Ubuntu/Linux (with Ryu already running on 127.0.0.1:6653 and REST on 8080):
  sudo python3 experiments/run_mininet_experiment.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.capture.flow_extractor import extract_flows_from_pcap
from src.capture.wireshark_capture import start_background_capture, summarize_pcap_stats
from src.config import MITIGATION_BASE_URL, PCAP_DIR, REPORTS_DIR
from src.inference.detector import ThreatDetector
from src.sdn.mininet_topology import create_network, verify_connectivity
from src.sdn.mitigation_client import MitigationClient
from src.utils.logger import get_logger

logger = get_logger("experiments.mininet")


def _check_http_reachability(host, target_ip: str = "10.0.0.100", port: int = 8081) -> bool:
    out = host.cmd(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 3 http://{target_ip}:{port}/")
    return out.strip() == "200"


def _check_ping_success(host, target_ip: str = "10.0.0.100", count: int = 3) -> bool:
    out = host.cmd(f"ping -c {count} -W 1 {target_ip}")
    return "0% packet loss" in out or "100% packet loss" not in out


def _summarize_phase_predictions(preds: list[dict]) -> dict:
    classes: dict[str, int] = {}
    inf_latencies = []
    mit_latencies = []
    mit_ok = 0
    mit_fail = 0
    for p in preds:
        cls = str(p.get("predicted_class", "Unknown"))
        classes[cls] = classes.get(cls, 0) + 1
        inf_latencies.append(float(p.get("inference_latency_ms", 0.0)))
        status = str(p.get("mitigation_status", ""))
        if status in ("blocked", "already_blocked"):
            mit_ok += 1
            mit_latencies.append(float(p.get("mitigation_latency_ms", 0.0)))
        elif status in ("failed", "rejected"):
            mit_fail += 1
    return {
        "total_flows": len(preds),
        "predicted_class_counts": classes,
        "avg_inference_latency_ms": round(sum(inf_latencies) / max(len(inf_latencies), 1), 3),
        "avg_mitigation_response_ms": round(sum(mit_latencies) / max(len(mit_latencies), 1), 3) if mit_latencies else 0.0,
        "successful_mitigations": mit_ok,
        "failed_mitigations": mit_fail,
    }


def run_experiment(controller_ip: str = "127.0.0.1", of_port: int = 6653) -> dict:
    client = MitigationClient(base_url=MITIGATION_BASE_URL)
    detector = ThreatDetector(mitigation_client=client, auto_mitigate=True)

    net = create_network(controller_ip=controller_ip, controller_port=of_port)
    results = {}
    try:
        ok, loss = verify_connectivity(net)
        results["baseline_connectivity_ok"] = ok
        results["baseline_ping_loss_pct"] = loss

        h1 = net.get("h1")
        h2 = net.get("h2")
        h3 = net.get("h3")
        h4 = net.get("h4")

        # Start legitimate HTTP server on h4:8081
        h4.cmd("python3 -m http.server 8081 >/tmp/h4_http.log 2>&1 &")
        time.sleep(1.5)

        # Phase 1: Normal traffic capture on s1-eth1 (facing h4)
        normal_pcap = PCAP_DIR / "exp_normal_traffic.pcap"
        cap_proc = start_background_capture("s1-eth1", normal_pcap)
        time.sleep(1.0)
        for _ in range(6):
            h1.cmd("curl -s http://10.0.0.100:8081/ >/dev/null")
            h2.cmd("ping -c 2 -i 0.2 10.0.0.100 >/dev/null")
            time.sleep(0.3)
        cap_proc.terminate()
        cap_proc.wait(timeout=5)

        normal_flows = extract_flows_from_pcap(normal_pcap)
        normal_preds = detector.evaluate_flows(normal_flows)
        results["normal_phase"] = {
            "pcap": summarize_pcap_stats(normal_pcap),
            "flows": len(normal_flows),
            "summary": _summarize_phase_predictions(normal_preds),
            "predictions": normal_preds,
            "h1_http_before_ok": _check_http_reachability(h1),
        }

        # Phase 2: Controlled attack test traffic from h3 -> h4 (SYN/port-probe burst inside isolated Mininet)
        attack_pcap = PCAP_DIR / "exp_attack_traffic.pcap"
        cap_proc = start_background_capture("s1-eth1", attack_pcap)
        time.sleep(1.0)
        # Generate controlled multi-port/high-rate TCP SYN burst from h3 -> h4
        h3.cmd(
            "python3 -c \"import socket,time; "
            "[ (lambda s: (s.setblocking(False), s.connect_ex(('10.0.0.100', p)), s.close()))(socket.socket()) "
            "for p in list(range(8000,8120))*3 ]; time.sleep(0.5)\""
        )
        time.sleep(2.0)
        cap_proc.terminate()
        cap_proc.wait(timeout=5)

        attack_flows = extract_flows_from_pcap(attack_pcap)
        attack_preds = detector.evaluate_flows(attack_flows)

        # Verify post-mitigation isolation vs legitimate continuity
        time.sleep(1.0)
        ovs_flows = subprocess.run(
            ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"],
            capture_output=True,
            text=True,
        ).stdout

        h3_blocked_http = not _check_http_reachability(h3)
        h1_normal_ok = _check_http_reachability(h1)
        h2_normal_ok = _check_ping_success(h2)

        results["attack_and_mitigation_phase"] = {
            "pcap": summarize_pcap_stats(attack_pcap),
            "flows": len(attack_flows),
            "summary": _summarize_phase_predictions(attack_preds),
            "predictions": attack_preds,
            "ryu_status": client.get_controller_status(),
            "h3_attacker_http_blocked": h3_blocked_http,
            "h1_normal_http_continues": h1_normal_ok,
            "h2_normal_ping_continues": h2_normal_ok,
            "ovs_s1_flows": ovs_flows,
        }

        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = REPORTS_DIR / "mininet_e2e_experiment.json"
        out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
        logger.info("Saved end-to-end Mininet experiment report to %s", out_path)
    finally:
        net.stop()

    return results


if __name__ == "__main__":
    summary = run_experiment()
    print(json.dumps(summary, indent=2))
