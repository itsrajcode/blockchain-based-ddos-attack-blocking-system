"""
detector/train_model.py
Offline training script.

Two modes:
  1. --dataset <path>   — train on a CSV (CICDDoS2019 or self-captured, see README).
  2. (default)          — generate synthetic data and train (works out of the box,
                          no dataset download required).

Outputs: data/model.pkl  +  data/label_encoder.pkl
Prints:  confusion matrix, classification report, feature importances.
"""

import os
import sys
import argparse
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.preprocessing import LabelEncoder

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detector.features import FEATURE_NAMES
from detector.config_loader import cfg

ROOT       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(ROOT, cfg["detection"]["model_path"])
DATA_DIR   = os.path.join(ROOT, "data")
os.makedirs(DATA_DIR, exist_ok=True)


# ── Synthetic data generator ──────────────────────────────────────────────────

def _gen_synthetic(n_normal: int = 8000, n_attack: int = 8000) -> pd.DataFrame:
    rng = np.random.default_rng(42)

    def _normal(n):
        pps = rng.uniform(5, 100, n)
        bps = pps * rng.uniform(300, 900, n)
        return pd.DataFrame({
            "packet_count"    : (pps * 2).astype(int),
            "byte_count"      : (bps * 2).astype(int),
            "syn_count"       : rng.integers(0, 3, n),
            "unique_dst_ports": rng.integers(1, 4, n),
            "avg_packet_size" : rng.uniform(300, 900, n),
            "flow_duration"   : rng.uniform(0.5, 2.0, n),
            "packets_per_second": pps,
            "bytes_per_second": bps,
            "tcp_ratio"       : rng.uniform(0.3, 0.9, n),
            "udp_ratio"       : rng.uniform(0.0, 0.3, n),
            "icmp_ratio"      : rng.uniform(0.0, 0.1, n),
            "syn_ratio"       : rng.uniform(0.0, 0.05, n),
            "label"           : 0,
        })

    def _attack(n):
        pps = rng.uniform(800, 5000, n)
        bps = pps * rng.uniform(40, 150, n)   # small packets (SYN/UDP flood)
        syn_r = rng.uniform(0.5, 1.0, n)
        return pd.DataFrame({
            "packet_count"    : (pps * 2).astype(int),
            "byte_count"      : (bps * 2).astype(int),
            "syn_count"       : (pps * 2 * syn_r).astype(int),
            "unique_dst_ports": rng.integers(1, 3, n),
            "avg_packet_size" : rng.uniform(40, 100, n),
            "flow_duration"   : rng.uniform(0.5, 2.0, n),
            "packets_per_second": pps,
            "bytes_per_second": bps,
            "tcp_ratio"       : rng.uniform(0.5, 1.0, n),
            "udp_ratio"       : rng.uniform(0.0, 0.5, n),
            "icmp_ratio"      : rng.uniform(0.0, 0.05, n),
            "syn_ratio"       : syn_r,
            "label"           : 1,
        })

    df = pd.concat([_normal(n_normal), _attack(n_attack)], ignore_index=True)
    return df.sample(frac=1, random_state=42).reset_index(drop=True)


# ── Training ──────────────────────────────────────────────────────────────────

def train(df: pd.DataFrame):
    X = df[FEATURE_NAMES].values
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=12,
        min_samples_leaf=5,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    print("\n── Classification Report ──")
    print(classification_report(y_test, y_pred, target_names=["normal", "attack"]))

    cm = confusion_matrix(y_test, y_pred)
    print("── Confusion Matrix ──")
    print(f"  TN={cm[0,0]}  FP={cm[0,1]}")
    print(f"  FN={cm[1,0]}  TP={cm[1,1]}")

    print("\n── Top Feature Importances ──")
    fi = sorted(zip(FEATURE_NAMES, clf.feature_importances_), key=lambda x: -x[1])
    for name, imp in fi[:8]:
        bar = "█" * int(imp * 40)
        print(f"  {name:<25} {bar} {imp:.4f}")

    joblib.dump(clf, MODEL_PATH)
    print(f"\n✅ Model saved → {MODEL_PATH}")
    return clf


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train DDoS detection model")
    parser.add_argument("--dataset", default=None,
                        help="Path to CSV with FEATURE_NAMES columns + 'label' (0/1).")
    parser.add_argument("--normal", type=int, default=8000, help="Synthetic normal samples")
    parser.add_argument("--attack", type=int, default=8000, help="Synthetic attack samples")
    args = parser.parse_args()

    if args.dataset:
        print(f"[Train] Loading dataset: {args.dataset}")
        df = pd.read_csv(args.dataset)
        missing = set(FEATURE_NAMES + ["label"]) - set(df.columns)
        if missing:
            sys.exit(f"[Train] ✗ Dataset is missing columns: {missing}")
    else:
        print(f"[Train] Generating synthetic dataset ({args.normal} normal + {args.attack} attack) ...")
        df = _gen_synthetic(args.normal, args.attack)
        csv_path = os.path.join(DATA_DIR, "synthetic_dataset.csv")
        df.to_csv(csv_path, index=False)
        print(f"[Train] Dataset saved → {csv_path}")

    train(df)
