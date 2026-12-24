"""
mitigation/firewall.py
Optional: mirrors blocklist changes to OS-level firewall rules.

Linux  : uses `iptables` (requires root)
Windows: uses `netsh advfirewall` (requires admin)

If neither is available, or if the call fails, it logs a warning and
continues — the app-layer blocklist is still the primary enforcement.
"""

import subprocess
import platform
import logging

log = logging.getLogger(__name__)
_OS = platform.system()


def _run(cmd: list, label: str):
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if result.returncode != 0:
            log.warning(f"[Firewall] {label} failed: {result.stderr.strip()}")
        else:
            log.info(f"[Firewall] {label} OK")
    except FileNotFoundError:
        log.warning(f"[Firewall] Command not found for: {label}")
    except Exception as e:
        log.warning(f"[Firewall] {label} error: {e}")


def block_ip(ip: str):
    """Add an OS firewall rule to drop all traffic from ip."""
    if _OS == "Linux":
        _run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"], f"iptables block {ip}")
    elif _OS == "Windows":
        _run(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name=DDoS_block_{ip}", "dir=in", "action=block", f"remoteip={ip}"],
            f"netsh block {ip}",
        )
    else:
        log.info(f"[Firewall] OS '{_OS}' not supported for auto-firewall rules.")


def unblock_ip(ip: str):
    """Remove the OS firewall rule for ip."""
    if _OS == "Linux":
        _run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], f"iptables unblock {ip}")
    elif _OS == "Windows":
        _run(
            ["netsh", "advfirewall", "firewall", "delete", "rule",
             f"name=DDoS_block_{ip}"],
            f"netsh unblock {ip}",
        )
