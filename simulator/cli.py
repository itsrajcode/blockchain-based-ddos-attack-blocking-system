"""
simulator/cli.py
Command-line interface for the DDoS Attack Simulator.

Usage examples:
  python cli.py --target 192.168.1.10 --port 8000 --type http --rate 500 --duration 30
  python cli.py --target 192.168.1.10 --type syn  --rate 1000 --duration 20
  python cli.py --target 192.168.1.10 --type udp  --rate 800  --duration 30
  python cli.py --target 192.168.1.10 --type http --rate 200  --duration 60

IMPORTANT:
  Only point this tool at a server and network you own or have explicit permission
  to test. Using this against any unauthorised device or network is illegal and
  unethical. This tool is for academic lab use only.
"""

import argparse
import sys
import threading
import time
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detector.config_loader import cfg

SIM_CFG = cfg.get("simulator", {})


def _banner():
    print("""
╔══════════════════════════════════════╗
║   DDoS Attack Simulator — LAB ONLY  ║
║   NEVER use on unauthorised targets  ║
╚══════════════════════════════════════╝""")


def main():
    _banner()
    parser = argparse.ArgumentParser(
        description="DDoS Attack Simulator (academic use only)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--target",   default=SIM_CFG.get("default_target", "127.0.0.1"),
                        help="Target IP address")
    parser.add_argument("--port",     type=int, default=SIM_CFG.get("default_port", 8000),
                        help="Target port")
    parser.add_argument("--type",     choices=["http", "syn", "udp"], default="http",
                        help="Attack type: http | syn | udp")
    parser.add_argument("--rate",     type=int, default=SIM_CFG.get("default_rate", 500),
                        help="Approximate packets/requests per second")
    parser.add_argument("--duration", type=int, default=SIM_CFG.get("default_duration", 30),
                        help="Attack duration in seconds (0 = run until Ctrl+C)")
    args = parser.parse_args()

    print(f"\n[Simulator] Target : {args.target}:{args.port}")
    print(f"[Simulator] Type   : {args.type.upper()} flood")
    print(f"[Simulator] Rate   : {args.rate} pps/rps")
    print(f"[Simulator] Duration: {'∞ (Ctrl+C to stop)' if args.duration == 0 else str(args.duration) + 's'}\n")

    stop_event = threading.Event()

    try:
        if args.type == "http":
            from simulator.http_flood import run
            run(args.target, args.port, args.rate, args.duration,
                stop_event, thread_count=SIM_CFG.get("http_threads", 50))

        elif args.type == "syn":
            from simulator.syn_flood import run
            run(args.target, args.port, args.rate, args.duration, stop_event)

        elif args.type == "udp":
            from simulator.udp_flood import run
            run(args.target, args.port, args.rate, args.duration, stop_event)

    except KeyboardInterrupt:
        print("\n[Simulator] Ctrl+C — stopping attack.")
        stop_event.set()

    print("[Simulator] Done.")


if __name__ == "__main__":
    main()
