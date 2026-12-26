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
from src.capture.wireshark_capture import (
    start_background_capture,
    stop_background_capture,
    summarize_pcap_stats,
)
from src.config import MITIGATION_BASE_URL, PCAP_DIR, REPORTS_DIR
from src.inference.detector import ThreatDetector
from src.sdn.mininet_topology import create_network, verify_connectivity
from src.sdn.mitigation_client import MitigationClient
from src.utils.logger import get_logger

logger = get_logger("experiments.mininet")


def _check_http_reachability(host, target_ip: str = "10.0.0.100", port: int = 80) -> bool:
    out = host.cmd(
        f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 2 --max-time 3 http://{target_ip}:{port}/"
    )
    return out.strip() == "200"


def _wait_for_controller_switches(
    client: MitigationClient,
    expected_dpids: tuple[int, ...] = (1, 2, 3),
    timeout_sec: float = 15.0,
) -> dict:
    """Wait until the OS-Ken/Ryu controller is reachable and all expected OVS switches connect."""
    deadline = time.monotonic() + timeout_sec
    last_status = None
    expected = sorted(expected_dpids)
    while time.monotonic() < deadline:
        status = client.get_controller_status()
        if status is not None:
            last_status = status
            dpids = sorted(status.get("connected_dpids", []))
            if dpids == expected:
                logger.info("All expected OVS switches connected: %s", dpids)
                return status
        time.sleep(0.5)
    raise RuntimeError(
        f"Controller did not report connected_dpids={expected} within {timeout_sec:.0f}s. "
        f"Last status={last_status}"
    )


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
    if client.get_controller_status() is None:
        raise RuntimeError(
            f"OS-Ken/Ryu controller REST API unreachable at {MITIGATION_BASE_URL}. "
            "Start src/sdn/ryu_controller.py before running this experiment."
        )

    detector = ThreatDetector(mitigation_client=client, auto_mitigate=True)
    net = create_network(controller_ip=controller_ip, controller_port=of_port)
    results = {}
    cap_proc = None
    h4 = None
    try:
        ctrl_status = _wait_for_controller_switches(client, expected_dpids=(1, 2, 3), timeout_sec=15.0)
        results["initial_controller_status"] = ctrl_status

        ok, loss = verify_connectivity(net)
        results["baseline_connectivity_ok"] = ok
        results["baseline_ping_loss_pct"] = loss
        if not ok:
            raise RuntimeError(
                f"Baseline Mininet connectivity failed (packet_loss={loss:.1f}%). "
                "Aborting before HTTP traffic to prevent hanging."
            )

        h1 = net.get("h1")
        h2 = net.get("h2")
        h3 = net.get("h3")
        h4 = net.get("h4")
        s1 = net.get("s1")
        conns = h4.connectionsTo(s1)
        capture_iface = conns[0][1].name if conns else "s1-eth1"
        logger.info("Capturing Mininet traffic on interface %s (h4 <-> s1)", capture_iface)

        # Start legitimate HTTP server on h4:80 and verify it responds 200 locally
        h4.cmd("pkill -f 'http.server 80' 2>/dev/null || true")
        h4.cmd("python3 -m http.server 80 >/tmp/h4_http.log 2>&1 &")
        server_ready = False
        for _ in range(10):
            if _check_http_reachability(h4, target_ip="127.0.0.1", port=80):
                server_ready = True
                break
            time.sleep(0.5)
        if not server_ready:
            raise RuntimeError("HTTP server on h4 (10.0.0.100:80) failed to become ready.")

        # Phase 1: Normal traffic capture on s1-eth1 (facing h4)
        normal_pcap = PCAP_DIR / "exp_normal_traffic.pcap"
        cap_proc = start_background_capture(capture_iface, normal_pcap)
        for _ in range(6):
            h1.cmd("curl -s --connect-timeout 2 --max-time 3 http://10.0.0.100:80/ >/dev/null || true")
            h2.cmd("ping -c 2 -W 1 -i 0.2 10.0.0.100 >/dev/null || true")
            time.sleep(0.3)
        stop_background_capture(cap_proc, normal_pcap)
        cap_proc = None

        normal_flows = extract_flows_from_pcap(normal_pcap)
        normal_preds = detector.evaluate_flows(normal_flows)
        results["normal_phase"] = {
            "pcap": summarize_pcap_stats(normal_pcap),
            "flows": len(normal_flows),
            "summary": _summarize_phase_predictions(normal_preds),
            "predictions": normal_preds,
            "h1_http_before_ok": _check_http_reachability(h1, port=80),
        }

        # Phase 2: Controlled attack test traffic from h3 -> h4 (PortScan + SYN burst inside isolated Mininet)
        attack_pcap = PCAP_DIR / "exp_attack_traffic.pcap"
        cap_proc = start_background_capture(capture_iface, attack_pcap)
        h3.cmd(
            "python3 -c \"import socket,time; "
            "[ (lambda s: (s.setblocking(False), s.connect_ex(('10.0.0.100', p)), s.close()))(socket.socket()) "
            "for p in list(range(20, 140))*3 ]; time.sleep(0.6)\""
        )
        time.sleep(1.5)
        stop_background_capture(cap_proc, attack_pcap)
        cap_proc = None

        attack_flows = extract_flows_from_pcap(attack_pcap)
        attack_preds = detector.evaluate_flows(attack_flows)

        # Verify post-mitigation isolation vs legitimate continuity FIRST so drop rules match real packets
        time.sleep(1.0)
        h3_blocked_http = not _check_http_reachability(h3, port=80)
        h1_normal_ok = _check_http_reachability(h1, port=80)
        h2_normal_ok = _check_ping_success(h2)

        # Dump OpenFlow tables from ALL switches (s1, s2, s3) because edge switch s3 drops h3 traffic
        # before it ever traverses the core link to s1.
        ovs_flows_by_switch = {}
        drop_packets_by_switch = {}
        drop_packets_total = 0
        for sw in ("s1", "s2", "s3"):
            sw_out = subprocess.run(
                ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", sw],
                capture_output=True,
                text=True,
            ).stdout
            ovs_flows_by_switch[sw] = sw_out
            sw_drop = 0
            for line in sw_out.splitlines():
                if "actions=drop" in line and "nw_src=10.0.0.3" in line:
                    for token in line.replace(",", " ").split():
                        if token.startswith("n_packets="):
                            try:
                                sw_drop += int(token.split("=", 1)[1])
                            except ValueError:
                                pass
            drop_packets_by_switch[sw] = sw_drop
            drop_packets_total += sw_drop
        ovs_flows = ovs_flows_by_switch["s1"]

        results["attack_and_mitigation_phase"] = {
            "pcap": summarize_pcap_stats(attack_pcap),
            "flows": len(attack_flows),
            "summary": _summarize_phase_predictions(attack_preds),
            "predictions": attack_preds,
            "ryu_status": client.get_controller_status(),
            "h3_attacker_http_blocked": h3_blocked_http,
            "h1_normal_http_continues": h1_normal_ok,
            "h2_normal_ping_continues": h2_normal_ok,
            "attacker_drop_rule_packets": drop_packets_total,
            "attacker_drop_rule_packets_by_switch": drop_packets_by_switch,
            "ovs_s1_flows": ovs_flows,
            "ovs_flows_by_switch": ovs_flows_by_switch,
        }

        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = REPORTS_DIR / "mininet_e2e_experiment.json"
        out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
        out_path.chmod(0o644)
        logger.info("Saved end-to-end Mininet experiment report to %s", out_path)
    finally:
        if cap_proc is not None:
            try:
                cap_proc.terminate()
                cap_proc.wait(timeout=3)
            except Exception:
                pass
        if h4 is not None:
            try:
                h4.cmd("pkill -f 'http.server 80' 2>/dev/null || true")
            except Exception:
                pass
        try:
            net.stop()
        except (AssertionError, Exception) as exc:
            logger.warning("Mininet cleanup warning (ignored safely): %s", exc)

    return results


if __name__ == "__main__":
    summary = run_experiment()
    print(json.dumps(summary, indent=2))
