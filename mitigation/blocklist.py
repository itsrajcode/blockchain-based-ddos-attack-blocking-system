"""
mitigation/blocklist.py
Thread-safe, TTL-based IP blocklist with:
  - Whitelist (IPs never blocked)
  - Escalating block durations for repeat offenders
  - Auto-unblock background thread
  - Manual unblock
"""

import threading
import time
from dataclasses import dataclass, field
from typing import Dict, Optional

from detector.config_loader import cfg

_MIT     = cfg["mitigation"]
_ESCL    = _MIT["escalation"]
_WHITELIST = set(_MIT.get("whitelist", []))
_CHECK_IV = _MIT.get("check_interval_seconds", 5)


@dataclass
class BlockEntry:
    ip: str
    blocked_at: float
    unblock_at: float
    offense_count: int
    attack_type: str
    reason: str


class Blocklist:
    """
    Singleton-style class. Import `blocklist` instance below.
    """

    def __init__(self):
        self._lock   = threading.Lock()
        self._blocks: Dict[str, BlockEntry] = {}
        self._offense_counts: Dict[str, int] = {}
        self._unblock_callbacks = []   # list of callables(ip)

        self._thread = threading.Thread(
            target=self._auto_unblock_loop,
            daemon=True,
            name="BlocklistAutoUnblock",
        )
        self._thread.start()

    # ── Public API ─────────────────────────────────────────────────────────────

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            entry = self._blocks.get(ip)
            if entry is None:
                return False
            if time.time() >= entry.unblock_at:
                del self._blocks[ip]
                return False
            return True

    def block(self, ip: str, attack_type: str = "unknown", reason: str = "") -> Optional[BlockEntry]:
        """
        Block an IP. Respects whitelist. Returns the BlockEntry or None if whitelisted.
        """
        if ip in _WHITELIST:
            return None

        with self._lock:
            count = self._offense_counts.get(ip, 0) + 1
            self._offense_counts[ip] = count

            if count == 1:
                duration = _ESCL["first_offense"]
            elif count == 2:
                duration = _ESCL["second_offense"]
            else:
                duration = _ESCL["third_and_above"]

            now = time.time()
            entry = BlockEntry(
                ip=ip,
                blocked_at=now,
                unblock_at=now + duration,
                offense_count=count,
                attack_type=attack_type,
                reason=reason,
            )
            self._blocks[ip] = entry
            return entry

    def unblock(self, ip: str):
        with self._lock:
            self._blocks.pop(ip, None)
        for cb in self._unblock_callbacks:
            try:
                cb(ip)
            except Exception:
                pass

    def all_blocks(self):
        """Return a list of dicts for the dashboard."""
        now = time.time()
        with self._lock:
            return [
                {
                    "ip"            : e.ip,
                    "attack_type"   : e.attack_type,
                    "offense_count" : e.offense_count,
                    "blocked_at"    : e.blocked_at,
                    "unblock_at"    : e.unblock_at,
                    "seconds_left"  : max(0, round(e.unblock_at - now)),
                }
                for e in self._blocks.values()
            ]

    def add_unblock_callback(self, fn):
        self._unblock_callbacks.append(fn)

    # ── Background auto-unblock ────────────────────────────────────────────────

    def _auto_unblock_loop(self):
        while True:
            time.sleep(_CHECK_IV)
            now = time.time()
            expired = []
            with self._lock:
                for ip, entry in list(self._blocks.items()):
                    if now >= entry.unblock_at:
                        expired.append(ip)
                        del self._blocks[ip]
            for ip in expired:
                print(f"[Blocklist] ⏱ Auto-unblocked: {ip}")
                for cb in self._unblock_callbacks:
                    try:
                        cb(ip)
                    except Exception:
                        pass


# Module-level singleton
blocklist = Blocklist()
