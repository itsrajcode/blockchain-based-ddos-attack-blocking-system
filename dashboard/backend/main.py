"""
dashboard/backend/main.py
FastAPI server — detection pipeline + WebSocket push + REST API.

Start: uvicorn dashboard.backend.main:app --host 0.0.0.0 --port 8000 --reload
  or : python -m dashboard.backend.main
"""

import asyncio
import json
import logging
import os
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import List

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from detector.capture  import CaptureThread, buffer as pkt_buffer
from detector.features import extract as extract_features
from detector import model as ml_model
from detector.config_loader import cfg
from mitigation.blocklist import blocklist
from mitigation.firewall  import block_ip, unblock_ip
from chainlog.hash_chain  import append as chain_append, verify as chain_verify, read_all as chain_read
from dashboard.backend.database import init_db, log_event, get_recent_events, get_stats_row

logging.basicConfig(level=cfg["logging"]["level"])
log = logging.getLogger("ddos-defense")

ROOT         = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FRONTEND_DIR = os.path.join(ROOT, cfg["dashboard"]["frontend_dir"])
WINDOW_SEC   = cfg["detection"]["window_seconds"]
PUSH_INTERVAL= cfg["dashboard"]["stats_push_interval"]

# ── Shared state ──────────────────────────────────────────────────────────────

_ws_clients: List[WebSocket] = []

_state = {
    "total_packets"    : 0,
    "normal_packets"   : 0,
    "attack_packets"   : 0,
    "attacks_detected" : 0,
    "false_positives"  : 0,   # manual override counter
    "pps_history"      : [],  # last 60 data points
    "attack_rate_history": [],
    "recent_events"    : [],  # last N attack events
}

_metrics = {
    "tp": 0, "fp": 0, "tn": 0, "fn": 0,
}


async def _broadcast(msg: dict):
    dead = []
    for ws in _ws_clients:
        try:
            await ws.send_text(json.dumps(msg))
        except Exception:
            dead.append(ws)
    for ws in dead:
        _ws_clients.remove(ws)


# ── Detection loop ────────────────────────────────────────────────────────────

async def _detection_loop():
    """
    Every WINDOW_SEC seconds: snapshot the packet buffer, extract features
    per IP, run the model, apply mitigation if attack.
    """
    while True:
        await asyncio.sleep(WINDOW_SEC)
        snapshot = pkt_buffer.snapshot_and_clear()

        total_pps    = 0
        attack_pps   = 0

        for src_ip, records in snapshot.items():
            if blocklist.is_blocked(src_ip):
                continue   # Already blocked — skip

            fv = extract_features(src_ip, records, WINDOW_SEC)
            ml_model.predict(fv)   # annotates fv.label + fv.confidence

            pps = fv.packets_per_second
            total_pps += pps
            _state["total_packets"] += fv.packet_count

            if fv.label == 1:  # attack
                attack_pps += pps
                _state["attack_packets"] += fv.packet_count
                _state["attacks_detected"] += 1
                _metrics["tp"] += 1

                # Determine severity label for the event
                rules = cfg["detection"]["rules"]
                if pps >= rules["pps_high"] or fv.syn_ratio >= rules["syn_ratio_high"]:
                    severity = "HIGH"
                elif pps >= rules["pps_medium"]:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"

                attack_type = (
                    "SYN Flood"  if fv.syn_ratio > 0.5  else
                    "UDP Flood"  if fv.udp_ratio > 0.6  else
                    "HTTP Flood" if fv.tcp_ratio > 0.5  else
                    "Mixed Flood"
                )

                event = {
                    "timestamp"  : datetime.now(timezone.utc).isoformat(),
                    "src_ip"     : src_ip,
                    "attack_type": attack_type,
                    "severity"   : severity,
                    "confidence" : fv.confidence,
                    "pps"        : round(pps, 1),
                    "syn_ratio"  : round(fv.syn_ratio, 3),
                    "action"     : "BLOCKED",
                }

                # Block
                entry = blocklist.block(src_ip, attack_type)
                block_ip(src_ip)   # optional OS firewall

                # Hash-chain log
                chain_entry = chain_append(event)
                event["chain_index"] = chain_entry["index"]
                event["chain_hash"]  = chain_entry["hash"][:16] + "..."

                # SQLite
                log_event(event)

                # Keep in-memory for dashboard
                _state["recent_events"].insert(0, event)
                _state["recent_events"] = _state["recent_events"][:cfg["dashboard"]["max_log_rows"]]

                log.warning(f"[Detection] 🚨 ATTACK from {src_ip} | {attack_type} | {severity} | {pps:.0f}pps")

                await _broadcast({"type": "attack_alert", "data": event})

            else:
                _state["normal_packets"] += fv.packet_count
                _metrics["tn"] += 1

        # Update history (keep 60 data points)
        _state["pps_history"].append(round(total_pps, 1))
        _state["attack_rate_history"].append(round(attack_pps, 1))
        if len(_state["pps_history"]) > 60:
            _state["pps_history"].pop(0)
            _state["attack_rate_history"].pop(0)


# ── Stats push loop ───────────────────────────────────────────────────────────

async def _stats_push_loop():
    while True:
        await asyncio.sleep(PUSH_INTERVAL)
        total = _metrics["tp"] + _metrics["fp"] + _metrics["tn"] + _metrics["fn"]
        tp, fp = _metrics["tp"], _metrics["fp"]
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall    = tp / (tp + _metrics["fn"]) if (tp + _metrics["fn"]) > 0 else 1.0

        payload = {
            "type": "stats",
            "data": {
                "total_packets"      : _state["total_packets"],
                "normal_packets"     : _state["normal_packets"],
                "attack_packets"     : _state["attack_packets"],
                "attacks_detected"   : _state["attacks_detected"],
                "blocked_ip_count"   : len(blocklist.all_blocks()),
                "chain_entries"      : len(chain_read()),
                "pps_history"        : _state["pps_history"],
                "attack_rate_history": _state["attack_rate_history"],
                "blocked_ips"        : blocklist.all_blocks(),
                "precision"          : round(precision, 3),
                "recall"             : round(recall, 3),
                "false_positives"    : _metrics["fp"],
                "system_status"      : (
                    "UNDER_ATTACK" if _state["attack_packets"] > _state["normal_packets"] * 0.3
                    else "ALERT"   if _state["attacks_detected"] > 0
                    else "PROTECTED"
                ),
            }
        }
        await _broadcast(payload)


# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    capture = CaptureThread()
    capture.start()
    asyncio.create_task(_detection_loop())
    asyncio.create_task(_stats_push_loop())
    yield
    capture.stop()


# ── App ───────────────────────────────────────────────────────────────────────

app = FastAPI(title="DDoS Defense System", lifespan=lifespan)

app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])


# ── Blocklist middleware (app-layer enforcement) ───────────────────────────────

@app.middleware("http")
async def block_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    # Allow dashboard and API regardless
    if request.url.path.startswith(("/api", "/ws", "/dashboard", "/docs", "/openapi")):
        return await call_next(request)
    if blocklist.is_blocked(client_ip):
        return JSONResponse(status_code=403, content={"detail": f"IP {client_ip} is blocked."})
    return await call_next(request)


# ── WebSocket ─────────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    _ws_clients.append(ws)
    try:
        while True:
            await ws.receive_text()   # Keep alive
    except WebSocketDisconnect:
        _ws_clients.remove(ws)


# ── REST API ──────────────────────────────────────────────────────────────────

@app.get("/api/stats")
def api_stats():
    total = _metrics["tp"] + _metrics["fp"] + _metrics["tn"] + _metrics["fn"]
    tp, fp = _metrics["tp"], _metrics["fp"]
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall    = tp / (tp + _metrics["fn"]) if (tp + _metrics["fn"]) > 0 else 1.0
    return {
        "total_packets"   : _state["total_packets"],
        "normal_packets"  : _state["normal_packets"],
        "attack_packets"  : _state["attack_packets"],
        "attacks_detected": _state["attacks_detected"],
        "blocked_ip_count": len(blocklist.all_blocks()),
        "chain_entries"   : len(chain_read()),
        "precision"       : round(precision, 3),
        "recall"          : round(recall, 3),
        "false_positives" : _metrics["fp"],
    }


@app.get("/api/attacks")
def api_attacks(limit: int = 50):
    return get_recent_events(limit)


@app.get("/api/blocked")
def api_blocked():
    return blocklist.all_blocks()


@app.delete("/api/blocked/{ip}")
def api_unblock(ip: str):
    blocklist.unblock(ip)
    unblock_ip(ip)
    return {"status": "unblocked", "ip": ip}


@app.post("/api/blocked/{ip}/false-positive")
def api_mark_fp(ip: str):
    """Mark a block as a false positive (increments FP counter, unblocks IP)."""
    blocklist.unblock(ip)
    unblock_ip(ip)
    _metrics["fp"] += 1
    if _metrics["tp"] > 0:
        _metrics["tp"] -= 1
    return {"status": "marked_as_false_positive", "ip": ip}


@app.get("/api/chain")
def api_chain(limit: int = 20):
    entries = chain_read()
    return entries[-limit:]


@app.get("/api/chain/verify")
def api_verify_chain():
    return chain_verify()


@app.post("/api/model/reload")
def api_reload_model():
    ml_model.reload()
    return {"status": "model reloaded"}


@app.get("/api/settings")
def api_get_settings():
    return {
        "block_duration" : cfg["mitigation"]["block_duration_seconds"],
        "threshold"      : cfg["detection"]["threshold"],
        "window_seconds" : cfg["detection"]["window_seconds"],
        "whitelist"      : cfg["mitigation"].get("whitelist", []),
    }


@app.post("/api/settings")
async def api_update_settings(request: Request):
    body = await request.json()
    if "threshold" in body:
        cfg["detection"]["threshold"] = float(body["threshold"])
    if "block_duration" in body:
        cfg["mitigation"]["block_duration_seconds"] = int(body["block_duration"])
    return {"status": "updated", "settings": body}


# ── Serve frontend ────────────────────────────────────────────────────────────

if os.path.isdir(FRONTEND_DIR):
    app.mount("/dashboard", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")


@app.get("/")
def root():
    return {"message": "DDoS Defense API running. Dashboard at /dashboard"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("dashboard.backend.main:app",
                host=cfg["server"]["host"],
                port=cfg["server"]["port"],
                reload=True)
