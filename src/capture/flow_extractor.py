"""Live & PCAP network flow feature extractor compatible with CICIDS2017 feature schemas.

Important Compatibility Note:
- CICIDS2017 was generated using CICFlowMeter, which produces up to 78 bidirectional
  flow features in microseconds (Flow Duration, Flow IAT, Active/Idle thresholds, TCP flags, etc.).
- Live packets captured via Scapy or tshark do not emit CICFlowMeter rows natively.
- This module groups packets into bidirectional 5-tuple flows (sorted endpoint key + protocol)
  with an active flow timeout, defines the first packet's sender as the Forward direction,
  and computes CICIDS2017-aligned features in microseconds.
- Documented Limitations / Approximations:
  1. Subflow/Bulk features (e.g., 'Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk') are set to 0.0
     when bulk-burst state is absent; in CICIDS2017 these columns are mostly zero-variance.
  2. 'Init_Win_bytes_forward' and 'Init_Win_bytes_backward' use the first observed TCP window
     size in each direction (0 for UDP/ICMP).
  3. Incomplete single-packet flows (where Flow Duration == 0) clamp duration to a minimum
     1 microsecond epsilon for rate calculations ('Flow Bytes/s', 'Flow Packets/s') to avoid
     infinite/NaN values while preserving finite statistical behavior.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet
from scapy.utils import rdpcap

from src.capture.wireshark_capture import PacketSummary, inspect_pcap_packets
from src.utils.logger import get_logger

logger = get_logger("capture.flow_extractor")

ACTIVE_THRESHOLD_US = 5_000_000.0  # 5 seconds idle splits Active vs Idle intervals (CICFlowMeter convention)


@dataclass
class FlowRecord:
    flow_key: Tuple[str, str, int, int, str]
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_time: float
    last_time: float
    features: Dict[str, float]


@dataclass
class _FlowAccumulator:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_ts: float
    last_ts: float
    all_ts: List[float] = field(default_factory=list)
    fwd_ts: List[float] = field(default_factory=list)
    bwd_ts: List[float] = field(default_factory=list)
    all_lens: List[int] = field(default_factory=list)
    fwd_lens: List[int] = field(default_factory=list)
    bwd_lens: List[int] = field(default_factory=list)
    fwd_hdr_bytes: int = 0
    bwd_hdr_bytes: int = 0
    fwd_payload_pkts: int = 0
    init_win_fwd: int = 0
    init_win_bwd: int = 0
    min_seg_fwd: int = 0
    fin_cnt: int = 0
    syn_cnt: int = 0
    rst_cnt: int = 0
    psh_cnt: int = 0
    ack_cnt: int = 0
    urg_cnt: int = 0
    ece_cnt: int = 0
    cwr_cnt: int = 0
    fwd_psh: int = 0
    bwd_psh: int = 0
    fwd_urg: int = 0
    bwd_urg: int = 0


def _stats(values: List[float]) -> Tuple[float, float, float, float, float]:
    """Return (total, mean, std, max, min) for a numeric sequence, or zeros if empty."""
    if not values:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(values, dtype=np.float64)
    return (
        float(arr.sum()),
        float(arr.mean()),
        float(arr.std(ddof=1)) if len(arr) > 1 else 0.0,
        float(arr.max()),
        float(arr.min()),
    )


def _iats_us(timestamps: List[float]) -> List[float]:
    if len(timestamps) < 2:
        return []
    ts_sorted = sorted(timestamps)
    return [(ts_sorted[i] - ts_sorted[i - 1]) * 1_000_000.0 for i in range(1, len(ts_sorted))]


def _active_idle_us(all_ts: List[float]) -> Tuple[List[float], List[float]]:
    if len(all_ts) < 2:
        return [], []
    ts_sorted = sorted(all_ts)
    active_durations: List[float] = []
    idle_durations: List[float] = []
    active_start = ts_sorted[0]
    active_end = ts_sorted[0]

    for t in ts_sorted[1:]:
        gap_us = (t - active_end) * 1_000_000.0
        if gap_us > ACTIVE_THRESHOLD_US:
            active_durations.append((active_end - active_start) * 1_000_000.0)
            idle_durations.append(gap_us)
            active_start = t
        active_end = t

    if active_end > active_start:
        active_durations.append((active_end - active_start) * 1_000_000.0)
    return active_durations, idle_durations


def _canonical_key(src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: str) -> Tuple[str, str, int, int, str]:
    ep1 = (src_ip, src_port)
    ep2 = (dst_ip, dst_port)
    if ep1 <= ep2:
        return (src_ip, dst_ip, src_port, dst_port, proto)
    return (dst_ip, src_ip, dst_port, src_port, proto)


def _parse_tcp_flags(flag_val: object) -> Dict[str, bool]:
    """Parse Scapy FlagValue/int or tshark hex flag string (e.g., '0x0012') into individual TCP flags."""
    bits = 0
    if isinstance(flag_val, int):
        bits = flag_val
    elif isinstance(flag_val, str):
        s = flag_val.strip()
        if s.startswith("0x"):
            try:
                bits = int(s, 16)
            except ValueError:
                bits = 0
        elif s.isdigit():
            bits = int(s)
        else:
            return {
                "FIN": "F" in s,
                "SYN": "S" in s,
                "RST": "R" in s,
                "PSH": "P" in s,
                "ACK": "A" in s,
                "URG": "U" in s,
                "ECE": "E" in s,
                "CWR": "C" in s,
            }
    else:
        try:
            bits = int(flag_val)
        except Exception:
            bits = 0

    return {
        "FIN": bool(bits & 0x01),
        "SYN": bool(bits & 0x02),
        "RST": bool(bits & 0x04),
        "PSH": bool(bits & 0x08),
        "ACK": bool(bits & 0x10),
        "URG": bool(bits & 0x20),
        "ECE": bool(bits & 0x40),
        "CWR": bool(bits & 0x80),
    }


def _finalize_accumulator(key: Tuple[str, str, int, int, str], acc: _FlowAccumulator) -> FlowRecord:
    dur_sec = max(acc.last_ts - acc.start_ts, 0.0)
    dur_us = dur_sec * 1_000_000.0
    safe_dur_sec = max(dur_sec, 1e-6)  # Avoid division by zero for single-packet / instant flows

    total_fwd = len(acc.fwd_lens)
    total_bwd = len(acc.bwd_lens)
    total_pkts = total_fwd + total_bwd

    fwd_tot_len, fwd_mean_len, fwd_std_len, fwd_max_len, fwd_min_len = _stats([float(x) for x in acc.fwd_lens])
    bwd_tot_len, bwd_mean_len, bwd_std_len, bwd_max_len, bwd_min_len = _stats([float(x) for x in acc.bwd_lens])
    all_tot_len, all_mean_len, all_std_len, all_max_len, all_min_len = _stats([float(x) for x in acc.all_lens])

    flow_iats = _iats_us(acc.all_ts)
    fwd_iats = _iats_us(acc.fwd_ts)
    bwd_iats = _iats_us(acc.bwd_ts)

    _, flow_iat_mean, flow_iat_std, flow_iat_max, flow_iat_min = _stats(flow_iats)
    fwd_iat_tot, fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min = _stats(fwd_iats)
    bwd_iat_tot, bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min = _stats(bwd_iats)

    active_list, idle_list = _active_idle_us(acc.all_ts)
    _, act_mean, act_std, act_max, act_min = _stats(active_list)
    _, idle_mean, idle_std, idle_max, idle_min = _stats(idle_list)

    proto_num = {"TCP": 6.0, "UDP": 17.0, "ICMP": 1.0}.get(acc.protocol, 0.0)
    down_up_ratio = float(total_bwd / total_fwd) if total_fwd > 0 else 0.0
    avg_pkt_size = float(all_tot_len / total_pkts) if total_pkts > 0 else 0.0

    features: Dict[str, float] = {
        "Destination Port": float(acc.dst_port),
        "Source Port": float(acc.src_port),
        "Protocol": proto_num,
        "Flow Duration": float(dur_us),
        "Total Fwd Packets": float(total_fwd),
        "Total Backward Packets": float(total_bwd),
        "Total Length of Fwd Packets": float(fwd_tot_len),
        "Total Length of Bwd Packets": float(bwd_tot_len),
        "Fwd Packet Length Max": float(fwd_max_len),
        "Fwd Packet Length Min": float(fwd_min_len),
        "Fwd Packet Length Mean": float(fwd_mean_len),
        "Fwd Packet Length Std": float(fwd_std_len),
        "Bwd Packet Length Max": float(bwd_max_len),
        "Bwd Packet Length Min": float(bwd_min_len),
        "Bwd Packet Length Mean": float(bwd_mean_len),
        "Bwd Packet Length Std": float(bwd_std_len),
        "Flow Bytes/s": float(all_tot_len / safe_dur_sec),
        "Flow Packets/s": float(total_pkts / safe_dur_sec),
        "Flow IAT Mean": float(flow_iat_mean),
        "Flow IAT Std": float(flow_iat_std),
        "Flow IAT Max": float(flow_iat_max),
        "Flow IAT Min": float(flow_iat_min),
        "Fwd IAT Total": float(fwd_iat_tot),
        "Fwd IAT Mean": float(fwd_iat_mean),
        "Fwd IAT Std": float(fwd_iat_std),
        "Fwd IAT Max": float(fwd_iat_max),
        "Fwd IAT Min": float(fwd_iat_min),
        "Bwd IAT Total": float(bwd_iat_tot),
        "Bwd IAT Mean": float(bwd_iat_mean),
        "Bwd IAT Std": float(bwd_iat_std),
        "Bwd IAT Max": float(bwd_iat_max),
        "Bwd IAT Min": float(bwd_iat_min),
        "Fwd PSH Flags": float(acc.fwd_psh),
        "Bwd PSH Flags": float(acc.bwd_psh),
        "Fwd URG Flags": float(acc.fwd_urg),
        "Bwd URG Flags": float(acc.bwd_urg),
        "Fwd Header Length": float(acc.fwd_hdr_bytes),
        "Bwd Header Length": float(acc.bwd_hdr_bytes),
        "Fwd Header Length.1": float(acc.fwd_hdr_bytes),
        "Fwd Packets/s": float(total_fwd / safe_dur_sec),
        "Bwd Packets/s": float(total_bwd / safe_dur_sec),
        "Min Packet Length": float(all_min_len),
        "Max Packet Length": float(all_max_len),
        "Packet Length Mean": float(all_mean_len),
        "Packet Length Std": float(all_std_len),
        "Packet Length Variance": float(all_std_len ** 2),
        "FIN Flag Count": float(acc.fin_cnt),
        "SYN Flag Count": float(acc.syn_cnt),
        "RST Flag Count": float(acc.rst_cnt),
        "PSH Flag Count": float(acc.psh_cnt),
        "ACK Flag Count": float(acc.ack_cnt),
        "URG Flag Count": float(acc.urg_cnt),
        "CWE Flag Count": float(acc.cwr_cnt),
        "ECE Flag Count": float(acc.ece_cnt),
        "Down/Up Ratio": down_up_ratio,
        "Average Packet Size": avg_pkt_size,
        "Avg Fwd Segment Size": float(fwd_mean_len),
        "Avg Bwd Segment Size": float(bwd_mean_len),
        "Fwd Avg Bytes/Bulk": 0.0,
        "Fwd Avg Packets/Bulk": 0.0,
        "Fwd Avg Bulk Rate": 0.0,
        "Bwd Avg Bytes/Bulk": 0.0,
        "Bwd Avg Packets/Bulk": 0.0,
        "Bwd Avg Bulk Rate": 0.0,
        "Subflow Fwd Packets": float(total_fwd),
        "Subflow Fwd Bytes": float(fwd_tot_len),
        "Subflow Bwd Packets": float(total_bwd),
        "Subflow Bwd Bytes": float(bwd_tot_len),
        "Init_Win_bytes_forward": float(acc.init_win_fwd),
        "Init_Win_bytes_backward": float(acc.init_win_bwd),
        "act_data_pkt_fwd": float(acc.fwd_payload_pkts),
        "min_seg_size_forward": float(acc.min_seg_fwd),
        "Active Mean": float(act_mean),
        "Active Std": float(act_std),
        "Active Max": float(act_max),
        "Active Min": float(act_min),
        "Idle Mean": float(idle_mean),
        "Idle Std": float(idle_std),
        "Idle Max": float(idle_max),
        "Idle Min": float(idle_min),
    }

    return FlowRecord(
        flow_key=key,
        src_ip=acc.src_ip,
        dst_ip=acc.dst_ip,
        src_port=acc.src_port,
        dst_port=acc.dst_port,
        protocol=acc.protocol,
        start_time=acc.start_ts,
        last_time=acc.last_ts,
        features=features,
    )


def extract_flows_from_packet_summaries(
    packets: List[PacketSummary],
    flow_timeout_sec: float = 120.0,
) -> List[FlowRecord]:
    """Group tshark PacketSummary records into bidirectional CICIDS2017-compatible flows."""
    active: Dict[Tuple[str, str, int, int, str], _FlowAccumulator] = {}
    finished: List[FlowRecord] = []

    for pkt in sorted(packets, key=lambda p: p.timestamp):
        key = _canonical_key(pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol)
        acc = active.get(key)
        if acc is not None and (pkt.timestamp - acc.last_ts) > flow_timeout_sec:
            finished.append(_finalize_accumulator(key, acc))
            acc = None

        if acc is None:
            acc = _FlowAccumulator(
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                start_ts=pkt.timestamp,
                last_ts=pkt.timestamp,
            )
            active[key] = acc

        is_fwd = pkt.src_ip == acc.src_ip and pkt.src_port == acc.src_port
        acc.last_ts = max(acc.last_ts, pkt.timestamp)
        acc.all_ts.append(pkt.timestamp)
        acc.all_lens.append(pkt.length)

        hdr_guess = 20 if pkt.protocol == "TCP" else (8 if pkt.protocol in ("UDP", "ICMP") else 0)
        if is_fwd:
            acc.fwd_ts.append(pkt.timestamp)
            acc.fwd_lens.append(pkt.length)
            acc.fwd_hdr_bytes += hdr_guess
            if pkt.length > 54:
                acc.fwd_payload_pkts += 1
            if acc.min_seg_fwd == 0 or hdr_guess < acc.min_seg_fwd:
                acc.min_seg_fwd = hdr_guess
        else:
            acc.bwd_ts.append(pkt.timestamp)
            acc.bwd_lens.append(pkt.length)
            acc.bwd_hdr_bytes += hdr_guess

        if pkt.protocol == "TCP" and pkt.tcp_flags:
            flags = _parse_tcp_flags(pkt.tcp_flags)
            acc.fin_cnt += int(flags["FIN"])
            acc.syn_cnt += int(flags["SYN"])
            acc.rst_cnt += int(flags["RST"])
            acc.psh_cnt += int(flags["PSH"])
            acc.ack_cnt += int(flags["ACK"])
            acc.urg_cnt += int(flags["URG"])
            acc.ece_cnt += int(flags["ECE"])
            acc.cwr_cnt += int(flags["CWR"])
            if is_fwd:
                acc.fwd_psh += int(flags["PSH"])
                acc.fwd_urg += int(flags["URG"])
            else:
                acc.bwd_psh += int(flags["PSH"])
                acc.bwd_urg += int(flags["URG"])

    for key, acc in active.items():
        finished.append(_finalize_accumulator(key, acc))

    finished.sort(key=lambda r: r.start_time)
    return finished


def extract_flows_from_scapy_packets(
    packets: List[Packet],
    flow_timeout_sec: float = 120.0,
) -> List[FlowRecord]:
    """Group Scapy packets into bidirectional CICIDS2017-compatible flows with full TCP window/header detail."""
    active: Dict[Tuple[str, str, int, int, str], _FlowAccumulator] = {}
    finished: List[FlowRecord] = []

    ip_packets = [p for p in packets if p.haslayer(IP)]
    ip_packets.sort(key=lambda p: float(p.time))

    for pkt in ip_packets:
        ip_layer = pkt[IP]
        ts = float(pkt.time)
        pkt_len = int(len(pkt))
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        ip_hdr_len = int(getattr(ip_layer, "ihl", 5) or 5) * 4

        src_port = 0
        dst_port = 0
        proto = "OTHER"
        l4_hdr_len = 0
        tcp_layer = None

        if pkt.haslayer(TCP):
            tcp_layer = pkt[TCP]
            proto = "TCP"
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            l4_hdr_len = int(getattr(tcp_layer, "dataofs", 5) or 5) * 4
        elif pkt.haslayer(UDP):
            udp_layer = pkt[UDP]
            proto = "UDP"
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
            l4_hdr_len = 8
        elif pkt.haslayer(ICMP):
            proto = "ICMP"
            l4_hdr_len = 8

        key = _canonical_key(src_ip, dst_ip, src_port, dst_port, proto)
        acc = active.get(key)
        if acc is not None and (ts - acc.last_ts) > flow_timeout_sec:
            finished.append(_finalize_accumulator(key, acc))
            acc = None

        if acc is None:
            acc = _FlowAccumulator(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto,
                start_ts=ts,
                last_ts=ts,
            )
            active[key] = acc

        is_fwd = src_ip == acc.src_ip and src_port == acc.src_port
        acc.last_ts = max(acc.last_ts, ts)
        acc.all_ts.append(ts)
        acc.all_lens.append(pkt_len)
        payload_len = max(pkt_len - ip_hdr_len - l4_hdr_len, 0)

        if is_fwd:
            acc.fwd_ts.append(ts)
            acc.fwd_lens.append(pkt_len)
            acc.fwd_hdr_bytes += l4_hdr_len
            if payload_len > 0:
                acc.fwd_payload_pkts += 1
            if acc.min_seg_fwd == 0 or (l4_hdr_len > 0 and l4_hdr_len < acc.min_seg_fwd):
                acc.min_seg_fwd = l4_hdr_len
            if tcp_layer is not None and acc.init_win_fwd == 0:
                acc.init_win_fwd = int(getattr(tcp_layer, "window", 0))
        else:
            acc.bwd_ts.append(ts)
            acc.bwd_lens.append(pkt_len)
            acc.bwd_hdr_bytes += l4_hdr_len
            if tcp_layer is not None and acc.init_win_bwd == 0:
                acc.init_win_bwd = int(getattr(tcp_layer, "window", 0))

        if tcp_layer is not None:
            flags = _parse_tcp_flags(tcp_layer.flags)
            acc.fin_cnt += int(flags["FIN"])
            acc.syn_cnt += int(flags["SYN"])
            acc.rst_cnt += int(flags["RST"])
            acc.psh_cnt += int(flags["PSH"])
            acc.ack_cnt += int(flags["ACK"])
            acc.urg_cnt += int(flags["URG"])
            acc.ece_cnt += int(flags["ECE"])
            acc.cwr_cnt += int(flags["CWR"])
            if is_fwd:
                acc.fwd_psh += int(flags["PSH"])
                acc.fwd_urg += int(flags["URG"])
            else:
                acc.bwd_psh += int(flags["PSH"])
                acc.bwd_urg += int(flags["URG"])

    for key, acc in active.items():
        finished.append(_finalize_accumulator(key, acc))

    finished.sort(key=lambda r: r.start_time)
    return finished


def extract_flows_from_pcap(pcap_path: Path, use_tshark_fallback: bool = True) -> List[FlowRecord]:
    """Extract CICIDS2017-compatible flow records from a PCAP file using Scapy (or tshark)."""
    try:
        packets = rdpcap(str(pcap_path))
        return extract_flows_from_scapy_packets(list(packets))
    except Exception as exc:
        if not use_tshark_fallback:
            raise
        logger.warning("Scapy PCAP read failed (%s); falling back to tshark inspector.", exc)
        summaries = inspect_pcap_packets(pcap_path)
        return extract_flows_from_packet_summaries(summaries)


def align_flow_features(flow: FlowRecord, selected_features: List[str]) -> np.ndarray:
    """Align extracted flow dictionary to exact training feature order, replacing invalid values with 0.0."""
    row = []
    for feat in selected_features:
        val = flow.features.get(feat, 0.0)
        if not np.isfinite(val):
            val = 0.0
        row.append(float(val))
    return np.asarray(row, dtype=np.float32)
