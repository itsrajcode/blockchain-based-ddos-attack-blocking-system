"""
detector/capture.py
Real-time packet capture using Scapy.
Sniffs on the configured interface and feeds packets into a rolling
per-source-IP buffer that the feature extractor reads every window_seconds.
"""

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

from detector.config_loader import cfg

# ── Per-packet record ─────────────────────────────────────────────────────────

@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str           # "TCP" | "UDP" | "ICMP" | "OTHER"
    size: int               # bytes
    syn_flag: bool
    ack_flag: bool


# ── Thread-safe buffer ────────────────────────────────────────────────────────

class PacketBuffer:
    """Rolling buffer of PacketRecords keyed by source IP."""

    def __init__(self):
        self._lock = threading.Lock()
        # {src_ip: [PacketRecord, ...]}
        self._buf: Dict[str, List[PacketRecord]] = defaultdict(list)

    def add(self, record: PacketRecord):
        with self._lock:
            self._buf[record.src_ip].append(record)

    def snapshot_and_clear(self) -> Dict[str, List[PacketRecord]]:
        """Return a copy of the current buffer and clear it atomically."""
        with self._lock:
            snap = dict(self._buf)
            self._buf = defaultdict(list)
            return snap

    def all_ips(self) -> List[str]:
        with self._lock:
            return list(self._buf.keys())


# Global singleton
buffer = PacketBuffer()


# ── Scapy callback ────────────────────────────────────────────────────────────

def _packet_callback(pkt):
    if not pkt.haslayer(IP):
        return

    ip = pkt[IP]
    proto = "OTHER"
    src_port = dst_port = 0
    syn = ack = False

    if pkt.haslayer(TCP):
        proto = "TCP"
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
        flags = pkt[TCP].flags
        syn = bool(flags & 0x02)
        ack = bool(flags & 0x10)
    elif pkt.haslayer(UDP):
        proto = "UDP"
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        proto = "ICMP"

    record = PacketRecord(
        timestamp=time.time(),
        src_ip=ip.src,
        dst_ip=ip.dst,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        size=len(pkt),
        syn_flag=syn,
        ack_flag=ack,
    )
    buffer.add(record)


# ── Capture thread ────────────────────────────────────────────────────────────

class CaptureThread(threading.Thread):
    """Background thread running Scapy's sniff()."""

    def __init__(self, iface: str = None, stop_event: threading.Event = None):
        super().__init__(daemon=True, name="PacketCaptureThread")
        self.iface = iface or cfg["server"]["interface"]
        self.stop_event = stop_event or threading.Event()
        self._running = False

    def run(self):
        if not SCAPY_AVAILABLE:
            print("[Capture] ⚠ Scapy not installed — running in simulation mode.")
            self._run_simulation_mode()
            return

        self._running = True
        print(f"[Capture] 🔍 Sniffing on interface '{self.iface}' ...")
        try:
            sniff(
                iface=self.iface,
                prn=_packet_callback,
                store=False,
                stop_filter=lambda _: self.stop_event.is_set(),
            )
        except Exception as e:
            print(f"[Capture] ⚠ Scapy sniff error: {e}")
            print("[Capture]   → Falling back to simulation mode.")
            self._run_simulation_mode()

    def _run_simulation_mode(self):
        """
        Fallback when Scapy or raw-socket permission is unavailable.
        Generates synthetic packet records so the rest of the pipeline works.
        Normal IPs generate low-rate traffic; attacker IPs generate bursts.
        """
        import random
        normal_ips  = [f"192.168.1.{i}" for i in range(2, 20)]
        attack_ips  = [f"10.0.0.{i}"   for i in range(1, 6)]
        all_ips     = normal_ips + attack_ips
        attack_set  = set(attack_ips[:2])   # First 2 are "attackers" initially

        while not self.stop_event.is_set():
            # Randomly promote an IP to attacker occasionally
            if random.random() < 0.01:
                attack_set = {random.choice(attack_ips)}

            for ip in all_ips:
                is_attack = ip in attack_set
                rate = random.randint(800, 1500) if is_attack else random.randint(5, 30)
                for _ in range(rate // 10):
                    proto = random.choice(["TCP", "UDP", "ICMP"])
                    buffer.add(PacketRecord(
                        timestamp=time.time(),
                        src_ip=ip,
                        dst_ip="127.0.0.1",
                        src_port=random.randint(1024, 65535),
                        dst_port=random.choice([80, 443, 8000]),
                        protocol=proto,
                        size=random.randint(40, 1500) if not is_attack else random.randint(40, 80),
                        syn_flag=(proto == "TCP" and is_attack and random.random() < 0.8),
                        ack_flag=False,
                    ))
            time.sleep(0.1)

    def stop(self):
        self.stop_event.set()
