# DDoS Defense Prototype — README

## Overview
A Python-based DDoS detection and prevention system for a final-year project, with:
- **Real-time packet capture** (Scapy or simulation fallback)
- **ML detection** (Random Forest, scikit-learn)
- **Auto-blocking** with TTL and escalating durations
- **Live dashboard** (FastAPI + WebSocket + Chart.js)
- **Attack simulator** (HTTP / SYN / UDP flood)
- **Tamper-evident hash-chain log**

## Active implementation

The supported server is `backend/main.py`. It combines a per-IP sliding-window
monitor, the small Random Forest in `backend/ml/model.pkl`, rule/ML decisions,
TTL IP blocking, SQLite audit logs, a durable three-node permissioned ledger,
and the dashboard at `/dashboard/`. The older `dashboard/backend/` prototype is
kept for reference and is not the recommended entry point.

```bash
.venv/bin/python backend/ml/train.py
.venv/bin/uvicorn main:app --app-dir backend --host 0.0.0.0 --port 8000
```

---

## Project Structure
```
ddos-defense-prototype/
├── detector/
│   ├── capture.py          # Scapy packet capture (+ simulation fallback)
│   ├── features.py         # Feature extraction per IP/window
│   ├── model.py            # Load + run ML model
│   ├── train_model.py      # Offline training script
│   └── config_loader.py    # Reads config.yaml
├── mitigation/
│   ├── blocklist.py        # TTL blocklist + whitelist + escalation
│   └── firewall.py         # Optional iptables/netsh integration
├── simulator/
│   ├── cli.py              # Main CLI entry point
│   ├── http_flood.py       # HTTP flood (no root needed)
│   ├── syn_flood.py        # TCP SYN flood (needs root)
│   └── udp_flood.py        # UDP flood (needs root)
├── dashboard/
│   ├── backend/
│   │   ├── main.py         # FastAPI app + WebSocket + REST API
│   │   └── database.py     # SQLite persistence
│   └── frontend/
│       ├── index.html      # Dashboard UI
│       ├── style.css       # Dark theme styling
│       └── app.js          # WebSocket client + Chart.js
├── logging/
│   └── hash_chain.py       # SHA-256 tamper-evident log chain
├── data/                   # auto-created: model.pkl, logs.db, hash_chain.jsonl
├── config.yaml             # ALL tunable parameters (edit this, not code)
└── requirements.txt
```

---

## Setup

### 1. Prerequisites
```bash
# Linux: install libpcap for Scapy packet capture
sudo apt install libpcap-dev      # Debian/Ubuntu
sudo pacman -S libpcap            # Arch Linux

# Windows: install Npcap from https://npcap.com
```

### 2. Create virtual environment & install
```bash
cd /path/to/modest-newton
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 3. Train the ML model
```bash
# Recommended: download CIC-DDoS2019 through KaggleHub and train on a
# balanced sample. The loader supports the current Parquet release and CSVs.
.venv/bin/python backend/ml/train.py --source kaggle --max-rows 100000

# Re-train later from the cached project download without network access
.venv/bin/python backend/ml/train.py --source csv \
  --dataset-path data/cicddos2019 --max-rows 100000

# Offline fallback when no dataset is available
.venv/bin/python backend/ml/train.py --source synthetic
```
Output: `backend/ml/model.pkl` plus evaluation metrics in
`backend/ml/model_metadata.json`.

The Kaggle download may require Kaggle credentials in the environment. The
dataset is sampled to keep the server model small; increase `--max-rows` when
you have enough memory and want a larger training run.

---

## Running the System

### Terminal 1 — Start the Detection + Dashboard server
```bash
cd /path/to/modest-newton

# Supported backend + dashboard:
.venv/bin/uvicorn main:app --app-dir backend --host 0.0.0.0 --port 8000 --reload
```

### Terminal 2 — Open the dashboard
Open in browser: **http://localhost:8000/dashboard**

### Terminal 3 — Run the attack simulator
```bash
cd /path/to/modest-newton

# HTTP flood — no root needed, works from any machine on the LAN
.venv/bin/python -m simulator.cli --target 192.168.1.10 --port 8000 --type http --rate 500 --duration 30

# SYN flood — needs root
sudo .venv/bin/python -m simulator.cli --target 192.168.1.10 --type syn --rate 1000 --duration 20

# UDP flood — needs root
sudo .venv/bin/python -m simulator.cli --target 192.168.1.10 --type udp --rate 800 --duration 30

# From a different machine on the LAN — just change --target to the server IP
.venv/bin/python -m simulator.cli --target 192.168.1.5 --type http --rate 300 --duration 60
```

---

## Configuration (`config.yaml`)
All tunable values — edit without touching code:

| Setting | Default | Description |
|---|---|---|
| `server.interface` | `lo` | Network interface to sniff (`eth0`, `wlan0`, etc.) |
| `detection.window_seconds` | `2` | Sliding window for feature extraction |
| `detection.threshold` | `0.5` | ML probability threshold (lower = more sensitive) |
| `mitigation.block_duration_seconds` | `300` | Default block = 5 min |
| `mitigation.escalation.*` | 300/900/3600 | Escalating durations per repeat offense |
| `mitigation.whitelist` | `[127.0.0.1]` | IPs that are NEVER blocked |
| `detection.rules.pps_high` | `1000` | Rule-based packets/sec threshold |
| `detection.rules.syn_ratio_high` | `0.75` | SYN flood threshold |

---

## REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/stats` | Current KPIs (packets, attacks, precision/recall) |
| GET | `/api/attacks?limit=50` | Recent attack events from SQLite |
| GET | `/api/blocked` | Currently blocked IPs + countdown |
| DELETE | `/api/blocked/{ip}` | Manually unblock an IP |
| POST | `/api/blocked/{ip}/false-positive` | Mark block as false positive |
| GET | `/api/chain?limit=20` | Last N hash-chain entries |
| GET | `/api/chain/verify` | Verify full chain integrity |
| POST | `/api/settings` | Update threshold/block_duration live |
| POST | `/api/model/reload` | Hot-reload model after retraining |
| WS | `/ws` | WebSocket stream (stats + attack alerts) |

---

## Tamper-Evident Hash Chain (Viva Demo)

Each attack event is appended to `data/hash_chain.jsonl`:
```
hash[n] = SHA-256( hash[n-1] + event_data_json )
```
To demonstrate tampering live:
1. Run `/api/chain/verify` → shows `"valid": true`
2. Manually edit any line in `hash_chain.jsonl` (e.g., change an IP)
3. Run `/api/chain/verify` → shows `"valid": false, "first_bad_index": N`

---

## Evaluation Metrics (Report Section)
- **Accuracy / Precision / Recall / F1** — from `train_model.py` output
- **Detection latency** — time from attack start to first block (measure manually during demo)
- **False-positive rate** — run normal traffic, count FPs on dashboard
- **Throughput** — monitor CPU / packets-per-sec before system lags

---

## ⚠ Legal & Ethical Notice
The attack simulator is for **academic, lab-only use** on servers and networks you **own or have explicit written permission to test**. Never point it at external servers or networks. State this scope in your project report.
