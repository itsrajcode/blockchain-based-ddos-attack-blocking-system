"""
Train the DDoS classifier used by the live detector.

Examples:
    # Existing offline fallback
    python backend/ml/train.py --source synthetic

    # Download the public Kaggle dataset and train on a bounded sample
    python backend/ml/train.py --source kaggle --max-rows 250000

    # Reuse a previously downloaded Kaggle directory or CSV
    python backend/ml/train.py --source csv --dataset-path /path/to/cicddos2019

The CIC-DDoS2019 CSV files contain flow-level features with names such as
``Total Fwd Packets`` and ``Flow Duration``. ``load_cicddos2019`` converts
those columns into the exact ten numeric features consumed by
``backend/modules/feature_extractor.py``.
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import re
import sys
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

# Keep this script runnable both as `python backend/ml/train.py` and as a module.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dataset_generator import generate, OUTPUT_PATH  # noqa: E402


FEATURES = [
    "packet_count", "total_bytes", "avg_packet_size",
    "packets_per_sec", "bytes_per_sec", "connection_count",
    "syn_count", "syn_ratio", "dst_port", "flow_duration",
]
LABEL = "label"
MODEL_PATH = Path(__file__).resolve().parent / "model.pkl"
METADATA_PATH = Path(__file__).resolve().parent / "model_metadata.json"
DATASET_HANDLE = "dhoogla/cicddos2019"
DEFAULT_CIC_DIR = ROOT / "data" / "cicddos2019"


def _normalise_column(name: str) -> str:
    """Make Kaggle/CIC column spelling differences easy to match."""
    return re.sub(r"[^a-z0-9]+", "", str(name).strip().lower())


def _column_map(columns: Iterable[str]) -> dict[str, str]:
    return {_normalise_column(column): column for column in columns}


def _find_column(columns: dict[str, str], *names: str) -> str | None:
    for name in names:
        if _normalise_column(name) in columns:
            return columns[_normalise_column(name)]
    return None


def _numeric(frame: pd.DataFrame, column: str | None, default: float = 0.0) -> pd.Series:
    if column is None:
        return pd.Series(default, index=frame.index, dtype="float64")
    return pd.to_numeric(frame[column], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(default)


def _label_values(series: pd.Series) -> pd.Series:
    """Map BENIGN/normal labels to 0 and every attack label to 1."""
    text = series.astype(str).str.strip().str.upper()
    numeric = pd.to_numeric(series, errors="coerce")
    values = np.where(
        numeric.notna(),
        (numeric != 0).astype(int),
        (~text.isin({"BENIGN", "NORMAL", "0", "FALSE"})).astype(int),
    )
    return pd.Series(values, index=series.index, dtype="int8")


def _convert_cic_chunk(raw: pd.DataFrame, source: str) -> pd.DataFrame:
    """Convert one CIC-DDoS2019 chunk into the live detector feature contract."""
    columns = _column_map(raw.columns)
    label_column = _find_column(columns, "Label", "label", "Class", "target")
    if label_column is None:
        raise ValueError(f"{source}: no Label/Class column found")

    fwd_packets = _numeric(raw, _find_column(columns, "Total Fwd Packets", "Fwd Packets"))
    bwd_packets = _numeric(raw, _find_column(columns, "Total Backward Packets", "Bwd Packets"))
    packet_count = fwd_packets + bwd_packets

    fwd_bytes = _numeric(raw, _find_column(columns, "Total Length of Fwd Packets", "Fwd Packets Length Total"))
    bwd_bytes = _numeric(raw, _find_column(columns, "Total Length of Bwd Packets", "Bwd Packets Length Total"))
    total_bytes = fwd_bytes + bwd_bytes

    # CIC-DDoS2019 stores Flow Duration in microseconds. Runtime snapshots use seconds.
    duration_us = _numeric(raw, _find_column(columns, "Flow Duration"))
    duration = (duration_us / 1_000_000.0).clip(lower=0.001)

    syn_count = _numeric(raw, _find_column(columns, "SYN Flag Count", "SYN Flag"))
    dst_port = _numeric(raw, _find_column(columns, "Destination Port", "Dst Port"))
    # The runtime monitor counts unique source ports in its window. One CIC row is
    # one flow, so one is the least misleading flow-level training proxy.
    connection_count = pd.Series(1.0, index=raw.index)

    result = pd.DataFrame({
        "packet_count": packet_count,
        "total_bytes": total_bytes,
        "avg_packet_size": total_bytes / packet_count.clip(lower=1),
        # Recompute rates from the same primitives used by the live monitor. This
        # avoids trusting malformed Infinity values in some CIC exports.
        "packets_per_sec": packet_count / duration,
        "bytes_per_sec": total_bytes / duration,
        "connection_count": connection_count,
        "syn_count": syn_count,
        "syn_ratio": syn_count / packet_count.clip(lower=1),
        "dst_port": dst_port,
        "flow_duration": duration,
        LABEL: _label_values(raw[label_column]),
    })
    result = result.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURES + [LABEL])
    result[FEATURES] = result[FEATURES].clip(lower=0)
    return result


def _data_files(root: Path) -> list[Path]:
    if root.is_file() and root.suffix.lower() in {".csv", ".parquet"}:
        return [root]
    return sorted(
        path for path in root.rglob("*")
        if path.is_file() and path.suffix.lower() in {".csv", ".parquet"}
    )


def download_cicddos2019(output_dir: Path = DEFAULT_CIC_DIR) -> Path:
    """Download the latest Kaggle dataset version through kagglehub."""
    if _data_files(output_dir):
        print(f"Using cached CIC-DDoS2019 files in {output_dir}")
        return output_dir
    try:
        import kagglehub
    except ImportError as exc:
        raise RuntimeError(
            "kagglehub is required for --source kaggle. Install requirements first."
        ) from exc

    output_dir.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {DATASET_HANDLE} with kagglehub ...")
    # This is the user's requested download API. output_dir keeps the dataset in
    # the project data directory instead of hiding it in a temporary cache.
    path = kagglehub.dataset_download(DATASET_HANDLE, output_dir=str(output_dir))
    print(f"Path to dataset files: {path}")
    return Path(path)


def load_cicddos2019(root: Path, max_rows: int = 250_000, chunksize: int = 100_000) -> pd.DataFrame:
    """Read CIC CSVs in chunks and keep a bounded, class-balanced sample."""
    files = _data_files(root)
    if not files:
        raise FileNotFoundError(f"No CSV or Parquet files found under {root}")

    # Half the cap per class prevents the first directory/file ordering from
    # producing a training set containing only BENIGN or only attacks.
    per_class_cap = max(1, max_rows // 2)
    buckets: dict[int, list[pd.DataFrame]] = {0: [], 1: []}
    counts = {0: 0, 1: 0}

    for csv_path in files:
        print(f"Reading {csv_path.name} ...")
        try:
            if csv_path.suffix.lower() == ".parquet":
                parquet_frame = pd.read_parquet(csv_path)
                chunks = (
                    parquet_frame.iloc[start:start + chunksize]
                    for start in range(0, len(parquet_frame), chunksize)
                )
            else:
                chunks = pd.read_csv(
                    csv_path, chunksize=chunksize, low_memory=False,
                    encoding_errors="ignore",
                )
            for raw in chunks:
                try:
                    converted = _convert_cic_chunk(raw, str(csv_path))
                except ValueError as exc:
                    print(f"Skipping {csv_path.name}: {exc}")
                    break
                if converted.empty:
                    continue
                for label, group in converted.groupby(LABEL):
                    label = int(label)
                    remaining = per_class_cap - counts[label]
                    if remaining <= 0:
                        continue
                    if len(group) > remaining:
                        group = group.sample(remaining, random_state=42)
                    buckets[label].append(group)
                    counts[label] += len(group)
                if all(value >= per_class_cap for value in counts.values()):
                    break
        except Exception as exc:
            print(f"Skipping unreadable data file {csv_path}: {exc}")
            continue

    frames = [pd.concat(parts, ignore_index=True) for parts in buckets.values() if parts]
    if len(frames) != 2:
        raise ValueError(f"Expected both normal and attack labels; collected counts={counts}")
    result = pd.concat(frames, ignore_index=True).sample(frac=1, random_state=42).reset_index(drop=True)
    print(f"CIC-DDoS2019 sample: {len(result):,} rows | normal={counts[0]:,} attack={counts[1]:,}")
    return result


def _load_training_data(source: str, dataset_path: str | None, max_rows: int) -> tuple[pd.DataFrame, str]:
    if source == "synthetic":
        if not Path(OUTPUT_PATH).exists():
            generate()
        return pd.read_csv(OUTPUT_PATH), "synthetic"
    if source == "kaggle":
        root = download_cicddos2019()
        return load_cicddos2019(root, max_rows=max_rows), DATASET_HANDLE
    if not dataset_path:
        raise ValueError("--dataset-path is required when --source csv")
    root = Path(dataset_path).expanduser().resolve()
    return load_cicddos2019(root, max_rows=max_rows), str(root)


def train(df: pd.DataFrame, dataset_name: str = "unknown"):
    missing = set(FEATURES + [LABEL]) - set(df.columns)
    if missing:
        raise ValueError(f"Training data is missing columns: {sorted(missing)}")
    df = df[FEATURES + [LABEL]].replace([np.inf, -np.inf], np.nan).dropna()
    df[LABEL] = pd.to_numeric(df[LABEL], errors="raise").astype(int)
    if df[LABEL].nunique() != 2:
        raise ValueError("Training data must contain both normal (0) and attack (1) rows")

    X = df[FEATURES].astype("float32").values
    y = df[LABEL].values
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=120,
        max_depth=12,
        min_samples_leaf=4,
        max_features="sqrt",
        n_jobs=-1,
        random_state=42,
        class_weight="balanced_subsample",
    )
    print(f"Training Random Forest on {len(X_train):,} rows ...")
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)[:, 1]
    cm = confusion_matrix(y_test, y_pred)
    metrics = {
        "dataset": dataset_name,
        "rows": int(len(df)),
        "attack_ratio": float(y.mean()),
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, zero_division=0)),
        "f1": float(f1_score(y_test, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, y_proba)),
        "confusion_matrix": cm.tolist(),
    }
    print(json.dumps(metrics, indent=2))
    print(classification_report(y_test, y_pred, target_names=["Normal", "Attack"], zero_division=0))

    print("Feature importances:")
    for feature, importance in sorted(zip(FEATURES, clf.feature_importances_), key=lambda pair: -pair[1]):
        print(f"  {feature:<22} {importance:.4f}")

    with MODEL_PATH.open("wb") as handle:
        pickle.dump(clf, handle)
    METADATA_PATH.write_text(json.dumps({**metrics, "features": FEATURES}, indent=2), encoding="utf-8")
    print(f"Model saved to: {MODEL_PATH}")
    print(f"Metrics saved to: {METADATA_PATH}")
    return clf


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the DDoS Random Forest classifier")
    parser.add_argument("--source", choices=("synthetic", "kaggle", "csv"), default="synthetic")
    parser.add_argument("--dataset-path", help="Downloaded CIC-DDoS2019 directory or CSV when --source csv")
    parser.add_argument("--max-rows", type=int, default=250_000, help="Maximum balanced CIC sample size")
    args = parser.parse_args()
    df, dataset_name = _load_training_data(args.source, args.dataset_path, args.max_rows)
    print(f"Dataset: {len(df):,} rows | attack ratio: {df[LABEL].mean():.1%}")
    train(df, dataset_name)


if __name__ == "__main__":
    main()
