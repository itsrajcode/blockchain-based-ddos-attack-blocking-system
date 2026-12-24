"""
detector/features.py
Converts a list of PacketRecords for one source IP into a feature vector
suitable for the ML model.
"""

from dataclasses import dataclass, field
from typing import List
import time

from detector.capture import PacketRecord


@dataclass
class FeatureVector:
    src_ip: str
    window_start: float
    window_end: float
    # --- core features ---
    packet_count: int    = 0
    byte_count: int      = 0
    syn_count: int       = 0
    ack_count: int       = 0
    unique_dst_ports: int = 0
    avg_packet_size: float = 0.0
    flow_duration: float = 0.0
    packets_per_second: float = 0.0
    bytes_per_second: float = 0.0
    tcp_ratio: float     = 0.0
    udp_ratio: float     = 0.0
    icmp_ratio: float    = 0.0
    syn_ratio: float     = 0.0    # syn_count / packet_count
    # label (set by detector, 0=normal, 1=attack)
    label: int           = 0
    confidence: float    = 0.0

    def to_model_input(self) -> List[float]:
        """Return feature list in the same order used during training."""
        return [
            self.packet_count,
            self.byte_count,
            self.syn_count,
            self.unique_dst_ports,
            self.avg_packet_size,
            self.flow_duration,
            self.packets_per_second,
            self.bytes_per_second,
            self.tcp_ratio,
            self.udp_ratio,
            self.icmp_ratio,
            self.syn_ratio,
        ]


FEATURE_NAMES = [
    "packet_count", "byte_count", "syn_count", "unique_dst_ports",
    "avg_packet_size", "flow_duration", "packets_per_second",
    "bytes_per_second", "tcp_ratio", "udp_ratio", "icmp_ratio", "syn_ratio",
]


def extract(src_ip: str, records: List[PacketRecord], window_sec: float) -> FeatureVector:
    """Build a FeatureVector from raw packet records for one IP/window."""
    if not records:
        now = time.time()
        return FeatureVector(src_ip=src_ip, window_start=now - window_sec, window_end=now)

    timestamps = [r.timestamp for r in records]
    t_start = min(timestamps)
    t_end   = max(timestamps)
    duration = max(t_end - t_start, 0.001)

    pkt_count  = len(records)
    byte_count = sum(r.size for r in records)
    syn_count  = sum(1 for r in records if r.syn_flag)
    ack_count  = sum(1 for r in records if r.ack_flag)
    dst_ports  = {r.dst_port for r in records}

    tcp_count  = sum(1 for r in records if r.protocol == "TCP")
    udp_count  = sum(1 for r in records if r.protocol == "UDP")
    icmp_count = sum(1 for r in records if r.protocol == "ICMP")

    return FeatureVector(
        src_ip            = src_ip,
        window_start      = t_start,
        window_end        = t_end,
        packet_count      = pkt_count,
        byte_count        = byte_count,
        syn_count         = syn_count,
        ack_count         = ack_count,
        unique_dst_ports  = len(dst_ports),
        avg_packet_size   = byte_count / pkt_count,
        flow_duration     = duration,
        packets_per_second= pkt_count / duration,
        bytes_per_second  = byte_count / duration,
        tcp_ratio         = tcp_count  / pkt_count,
        udp_ratio         = udp_count  / pkt_count,
        icmp_ratio        = icmp_count / pkt_count,
        syn_ratio         = syn_count  / pkt_count,
    )
