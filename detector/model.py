"""
detector/model.py
Loads the trained scikit-learn model and runs inference on FeatureVectors.
Falls back to rule-based detection when the model file is not found.
"""

import os
import joblib
import numpy as np

from detector.features import FeatureVector
from detector.config_loader import cfg

_ROOT       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MODEL_PATH = os.path.join(_ROOT, cfg["detection"]["model_path"])
_THRESHOLD  = float(cfg["detection"]["threshold"])
_RULES      = cfg["detection"]["rules"]

_model = None

def _load():
    global _model
    if os.path.exists(_MODEL_PATH):
        _model = joblib.load(_MODEL_PATH)
        print(f"[Model] ✅ Loaded model from {_MODEL_PATH}")
    else:
        print(f"[Model] ⚠ No model at {_MODEL_PATH} — using rule-based fallback.")

_load()


def predict(fv: FeatureVector) -> FeatureVector:
    """
    Annotates fv.label and fv.confidence in-place, then returns fv.
    Uses ML model if available, otherwise applies rule-based thresholds.
    """
    if _model is not None:
        X = np.array([fv.to_model_input()])
        proba = _model.predict_proba(X)[0][1]   # probability of class 1 (attack)
        fv.confidence = round(float(proba), 4)
        fv.label = 1 if proba >= _THRESHOLD else 0
    else:
        # Rule-based fallback
        attack = (
            fv.packets_per_second >= _RULES["pps_low"] or
            fv.syn_ratio          >= _RULES["syn_ratio_high"] or
            fv.bytes_per_second   >= _RULES["bytes_per_sec_high"]
        )
        fv.label      = 1 if attack else 0
        fv.confidence = 0.95 if attack else 0.05  # fixed confidence for rules

    return fv


def reload():
    """Hot-reload the model (call after retraining without restarting the server)."""
    _load()
