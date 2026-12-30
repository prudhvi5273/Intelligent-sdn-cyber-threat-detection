"""Wireshark / tshark packet capture and packet inspection utilities."""

from __future__ import annotations

import csv
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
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


def find_dumpcap_binary() -> Optional[str]:
    """Locate Wireshark's dumpcap capture engine (avoids slow tshark extcap probing)."""
    found = shutil.which("dumpcap")
    if found:
        return found
    win_default = Path(r"C:\Program Files\Wireshark\dumpcap.exe")
    if win_default.exists():
        return str(win_default)
    return None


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
    """Capture live network packets from an interface (e.g., OVS s1-eth1 or Windows Wi-Fi) into a PCAP file."""
    PCAP_DIR.mkdir(parents=True, exist_ok=True)
    if output_pcap is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_iface = re.sub(r"[^A-Za-z0-9_.-]+", "_", interface).strip("_")[:48] or "iface"
        output_pcap = PCAP_DIR / f"capture_{safe_iface}_{stamp}.pcap"

    dumpcap_bin = find_dumpcap_binary()
    if dumpcap_bin:
        cmd = [
            dumpcap_bin,
            "-i",
            interface,
            "-P",
            "-a",
            f"duration:{duration_seconds}",
            "-f",
            bpf_filter,
            "-w",
            str(output_pcap),
        ]
    else:
        tshark_bin = find_tshark_binary()
        cmd = [
            tshark_bin,
            "-i",
            interface,
            "-F",
            "pcap",
            "-a",
            f"duration:{duration_seconds}",
            "-f",
            bpf_filter,
            "-w",
            str(output_pcap),
        ]

    logger.info("Starting live capture: %s", " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"Capture exited with code {proc.returncode}")
    logger.info("Saved PCAP capture to %s (%d bytes)", output_pcap, output_pcap.stat().st_size)
    return output_pcap


def _build_capture_cmd(interface: str, target_pcap: Path, bpf_filter: str) -> List[str]:
    dumpcap_bin = find_dumpcap_binary()
    if dumpcap_bin:
        return [dumpcap_bin, "-i", interface, "-P", "-f", bpf_filter, "-w", str(target_pcap)]
    tcpdump_bin = shutil.which("tcpdump")
    if tcpdump_bin:
        return [tcpdump_bin, "-i", interface, "-U", "-w", str(target_pcap), bpf_filter]
    tshark_bin = find_tshark_binary()
    return [tshark_bin, "-i", interface, "-F", "pcap", "-f", bpf_filter, "-w", str(target_pcap)]


def start_background_capture(
    interface: str,
    output_pcap: Path,
    bpf_filter: str = "ip",
    startup_timeout_sec: float = 8.0,
) -> subprocess.Popen:
    """Start non-blocking Wireshark capture into a staging temp path, then flush into output_pcap.

    Using a process-owned staging directory avoids permission-denied errors when dumpcap
    writes under a group-restricted project folder (without resorting to chmod 777).
    """
    output_pcap.parent.mkdir(parents=True, exist_ok=True)
    if output_pcap.exists():
        output_pcap.unlink()

    stage_dir = Path(tempfile.mkdtemp(prefix="sdn_cap_"))
    stage_dir.chmod(0o755)
    stage_pcap = stage_dir / output_pcap.name

    cmd = _build_capture_cmd(interface, stage_pcap, bpf_filter)
    logger.info("Launching background capture on %s -> %s (staging: %s)", interface, output_pcap, stage_pcap)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    proc._capture_stage_dir = stage_dir  # type: ignore[attr-defined]
    proc._capture_stage_pcap = stage_pcap  # type: ignore[attr-defined]

    deadline = time.monotonic() + startup_timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            # Fallback to tcpdump if dumpcap fails due to permissions/capabilities
            tcpdump_bin = shutil.which("tcpdump")
            if tcpdump_bin and "dumpcap" in cmd[0]:
                logger.warning("dumpcap exited (%s); retrying with tcpdump.", err.strip())
                fb_cmd = [tcpdump_bin, "-i", interface, "-U", "-w", str(stage_pcap), bpf_filter]
                proc = subprocess.Popen(fb_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                proc._capture_stage_dir = stage_dir  # type: ignore[attr-defined]
                proc._capture_stage_pcap = stage_pcap  # type: ignore[attr-defined]
                deadline = time.monotonic() + startup_timeout_sec
                cmd = fb_cmd
                continue
            raise RuntimeError(f"Capture exited prematurely (code={proc.returncode}): {err.strip()}")
        if stage_pcap.exists():
            time.sleep(0.25)
            return proc
        time.sleep(0.15)

    logger.warning("Capture file %s did not appear within %.1fs; proceeding cautiously.", stage_pcap, startup_timeout_sec)
    return proc


def stop_background_capture(proc: subprocess.Popen, output_pcap: Path, timeout_sec: float = 5.0) -> None:
    """Gracefully stop capture via SIGINT, move PCAP to output_pcap with 0644 perms, and clean staging."""
    stage_dir: Optional[Path] = getattr(proc, "_capture_stage_dir", None)
    stage_pcap: Path = getattr(proc, "_capture_stage_pcap", output_pcap)

    if proc.poll() is None:
        try:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=timeout_sec)
        except Exception:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    if not stage_pcap.exists() or stage_pcap.stat().st_size == 0:
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"Captured PCAP missing or empty at {stage_pcap}. stderr={err.strip()}")

    if stage_pcap != output_pcap:
        output_pcap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(stage_pcap, output_pcap)
        output_pcap.chmod(0o644)
        sudo_uid = os.getenv("SUDO_UID")
        sudo_gid = os.getenv("SUDO_GID")
        if sudo_uid and sudo_gid:
            try:
                os.chown(output_pcap, int(sudo_uid), int(sudo_gid))
            except OSError:
                pass

    if stage_dir and stage_dir.exists():
        shutil.rmtree(stage_dir, ignore_errors=True)

    logger.info("Stopped capture cleanly -> %s (%d bytes)", output_pcap, output_pcap.stat().st_size)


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
