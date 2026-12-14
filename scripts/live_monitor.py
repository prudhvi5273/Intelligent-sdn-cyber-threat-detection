"""Live traffic capture + flow extraction + CNN-LSTM inference + Ryu SDN mitigation loop."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.capture.flow_extractor import extract_flows_from_pcap
from src.capture.wireshark_capture import capture_pcap, summarize_pcap_stats
from src.config import MITIGATION_BASE_URL, PCAP_DIR
from src.inference.detector import ThreatDetector
from src.sdn.mitigation_client import MitigationClient
from src.utils.logger import get_logger

logger = get_logger("scripts.live_monitor")


def process_pcap_once(pcap_path: Path, detector: ThreatDetector) -> dict:
    """Analyze a PCAP file end-to-end and trigger mitigation for detected attacks."""
    stats = summarize_pcap_stats(pcap_path)
    flows = extract_flows_from_pcap(pcap_path)
    results = detector.evaluate_flows(flows)
    malicious = [r for r in results if r["is_malicious"]]
    logger.info(
        "Processed %s | packets=%d | flows=%d | malicious=%d",
        pcap_path.name,
        stats["packet_count"],
        len(flows),
        len(malicious),
    )
    return {
        "pcap_stats": stats,
        "flows_extracted": len(flows),
        "detections": results,
    }


def run_live_loop(
    interface: str,
    window_seconds: int = 5,
    cycles: int = 0,
    controller_url: str = MITIGATION_BASE_URL,
) -> None:
    """Continuously capture rolling tshark windows on an interface and run IDS + mitigation."""
    client = MitigationClient(base_url=controller_url)
    detector = ThreatDetector(mitigation_client=client, auto_mitigate=True)

    iteration = 0
    logger.info("Starting live IDS monitoring on interface=%s (window=%ds)", interface, window_seconds)
    while cycles == 0 or iteration < cycles:
        iteration += 1
        pcap_file = PCAP_DIR / f"live_{interface}_{int(time.time())}.pcap"
        try:
            capture_pcap(interface=interface, duration_seconds=window_seconds, output_pcap=pcap_file)
            process_pcap_once(pcap_file, detector)
        except KeyboardInterrupt:
            logger.info("Live monitoring interrupted by user.")
            break
        except Exception as exc:
            logger.error("Capture/inference error in cycle %d: %s", iteration, exc)
            time.sleep(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="Live Wireshark -> CNN-LSTM -> Ryu SDN Monitor")
    parser.add_argument("--interface", default="s1-eth1", help="Network interface to capture (e.g., s1-eth1)")
    parser.add_argument("--window", type=int, default=5, help="Capture window in seconds")
    parser.add_argument("--cycles", type=int, default=0, help="Number of capture cycles (0 = infinite)")
    parser.add_argument("--pcap", type=Path, default=None, help="Optional offline PCAP to replay through detector")
    parser.add_argument("--controller-url", default=MITIGATION_BASE_URL)
    args = parser.parse_args()

    if args.pcap is not None:
        detector = ThreatDetector(mitigation_client=MitigationClient(base_url=args.controller_url))
        summary = process_pcap_once(args.pcap, detector)
        print(f"Analyzed {summary['flows_extracted']} flows from {args.pcap}")
    else:
        run_live_loop(
            interface=args.interface,
            window_seconds=args.window,
            cycles=args.cycles,
            controller_url=args.controller_url,
        )


if __name__ == "__main__":
    main()
