"""Wireshark / tshark packet capture and packet inspection utilities."""

from __future__ import annotations

import csv
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from src.config import PCAP_DIR
from src.utils.logger import get_logger

logger = get_logger("capture.wireshark")


def find_tshark_binary() -> str:
    """Locate tshark binary on Linux/WSL or standard Windows Wireshark install path."""
    found = shutil.which("tshark")
    if found:
        return found
    win_default = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if win_default.exists():
        return str(win_default)
    raise FileNotFoundError("tshark executable not found in PATH or C:\\Program Files\\Wireshark\\tshark.exe")


@dataclass
class PacketSummary:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    tcp_flags: str


def capture_pcap(
    interface: str,
    duration_seconds: int = 15,
    output_pcap: Optional[Path] = None,
    bpf_filter: str = "ip",
) -> Path:
    """Capture live network packets from an interface (e.g., OVS s1-eth1 or eth0) into a PCAP file."""
    tshark_bin = find_tshark_binary()
    PCAP_DIR.mkdir(parents=True, exist_ok=True)
    if output_pcap is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        output_pcap = PCAP_DIR / f"capture_{interface}_{stamp}.pcap"

    cmd = [
        tshark_bin,
        "-i",
        interface,
        "-a",
        f"duration:{duration_seconds}",
        "-f",
        bpf_filter,
        "-w",
        str(output_pcap),
    ]
    logger.info("Starting tshark capture: %s", " ".join(cmd))
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    logger.info("Saved PCAP capture to %s (%d bytes)", output_pcap, output_pcap.stat().st_size)
    return output_pcap


def start_background_capture(
    interface: str,
    output_pcap: Path,
    bpf_filter: str = "ip",
) -> subprocess.Popen:
    """Start non-blocking tshark capture process; caller terminates it when test concludes."""
    tshark_bin = find_tshark_binary()
    output_pcap.parent.mkdir(parents=True, exist_ok=True)
    cmd = [tshark_bin, "-i", interface, "-f", bpf_filter, "-w", str(output_pcap)]
    logger.info("Launching background tshark on %s -> %s", interface, output_pcap)
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def inspect_pcap_packets(pcap_path: Path, limit: int = 5000) -> List[PacketSummary]:
    """Use tshark to extract 5-tuple, protocol, packet length, timestamp, and TCP flags from a PCAP."""
    tshark_bin = find_tshark_binary()
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    cmd = [
        tshark_bin,
        "-r",
        str(pcap_path),
        "-Y",
        "ip",
        "-T",
        "fields",
        "-E",
        "separator=,",
        "-E",
        "quote=d",
        "-E",
        "occurrence=f",
        "-e",
        "frame.time_epoch",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "ip.proto",
        "-e",
        "tcp.srcport",
        "-e",
        "tcp.dstport",
        "-e",
        "udp.srcport",
        "-e",
        "udp.dstport",
        "-e",
        "frame.len",
        "-e",
        "tcp.flags",
        "-c",
        str(limit),
    ]
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    packets: List[PacketSummary] = []

    proto_map = {"6": "TCP", "17": "UDP", "1": "ICMP"}
    reader = csv.reader(proc.stdout.splitlines())
    for row in reader:
        if len(row) < 10:
            continue
        ts_str, src_ip, dst_ip, ip_proto, tcp_sp, tcp_dp, udp_sp, udp_dp, flen, tcp_flags = row[:10]
        if not src_ip or not dst_ip:
            continue
        src_port = int(tcp_sp or udp_sp or 0)
        dst_port = int(tcp_dp or udp_dp or 0)
        packets.append(
            PacketSummary(
                timestamp=float(ts_str or 0.0),
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto_map.get(ip_proto, ip_proto or "OTHER"),
                length=int(flen or 0),
                tcp_flags=tcp_flags or "",
            )
        )
    return packets


def summarize_pcap_stats(pcap_path: Path) -> Dict:
    """Summarize total packets, unique endpoints, and protocol breakdown for experimental reporting."""
    pkts = inspect_pcap_packets(pcap_path, limit=50000)
    proto_counts: Dict[str, int] = {}
    src_ips = set()
    dst_ips = set()
    total_bytes = 0
    for p in pkts:
        proto_counts[p.protocol] = proto_counts.get(p.protocol, 0) + 1
        src_ips.add(p.src_ip)
        dst_ips.add(p.dst_ip)
        total_bytes += p.length
    duration = (pkts[-1].timestamp - pkts[0].timestamp) if len(pkts) >= 2 else 0.0
    return {
        "pcap_file": str(pcap_path),
        "packet_count": len(pkts),
        "total_bytes": total_bytes,
        "capture_duration_sec": round(float(duration), 4),
        "unique_src_ips": sorted(src_ips),
        "unique_dst_ips": sorted(dst_ips),
        "protocol_counts": proto_counts,
    }
