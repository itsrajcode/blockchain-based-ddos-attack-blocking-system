"""
logging/hash_chain.py
Tamper-evident append-only hash chain stored in a JSONL file.

Each entry:
  {
    "index":      <int>,
    "timestamp":  <ISO-8601>,
    "event":      <dict>,
    "prev_hash":  <hex>,
    "hash":       <hex>   ← SHA-256(prev_hash + event JSON)
  }

Verification: re-compute every hash and check prev_hash linkage.
If any entry is modified, all subsequent hashes break — demonstrable live.
"""

import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detector.config_loader import cfg

ROOT       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CHAIN_PATH = os.path.join(ROOT, cfg["logging"]["hash_chain_path"])
os.makedirs(os.path.dirname(_CHAIN_PATH), exist_ok=True)

_GENESIS_HASH = "0" * 64   # Fixed starting hash

_lock = threading.Lock()


# ── Internal helpers ──────────────────────────────────────────────────────────

def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


def _last_entry() -> Dict | None:
    """Read the last line of the chain file without loading everything."""
    if not os.path.exists(_CHAIN_PATH):
        return None
    last = None
    with open(_CHAIN_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                last = json.loads(line)
    return last


def _next_index() -> int:
    last = _last_entry()
    return (last["index"] + 1) if last else 0


def _prev_hash() -> str:
    last = _last_entry()
    return last["hash"] if last else _GENESIS_HASH


# ── Public API ────────────────────────────────────────────────────────────────

def append(event: Dict[str, Any]) -> Dict:
    """
    Append an event to the chain. Returns the full entry dict.
    Thread-safe.
    """
    with _lock:
        index     = _next_index()
        prev_hash = _prev_hash()
        timestamp = datetime.now(timezone.utc).isoformat()

        payload   = json.dumps(event, sort_keys=True, default=str)
        raw       = prev_hash + payload
        entry_hash = _sha256(raw)

        entry = {
            "index"    : index,
            "timestamp": timestamp,
            "event"    : event,
            "prev_hash": prev_hash,
            "hash"     : entry_hash,
        }

        with open(_CHAIN_PATH, "a") as f:
            f.write(json.dumps(entry) + "\n")

        return entry


def read_all() -> List[Dict]:
    """Return all entries in chain order (oldest first)."""
    if not os.path.exists(_CHAIN_PATH):
        return []
    entries = []
    with open(_CHAIN_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def verify() -> Dict[str, Any]:
    """
    Verify the full chain integrity.
    Returns {"valid": bool, "total": int, "first_bad_index": int | None}
    """
    entries   = read_all()
    prev_hash = _GENESIS_HASH
    for entry in entries:
        payload    = json.dumps(entry["event"], sort_keys=True, default=str)
        raw        = entry["prev_hash"] + payload
        expected   = _sha256(raw)

        if entry["prev_hash"] != prev_hash or entry["hash"] != expected:
            return {"valid": False, "total": len(entries), "first_bad_index": entry["index"]}
        prev_hash = entry["hash"]

    return {"valid": True, "total": len(entries), "first_bad_index": None}
