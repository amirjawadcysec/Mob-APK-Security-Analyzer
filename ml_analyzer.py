"""
ml_analyzer.py - Load trained model and generate risk predictions
"""

import os
import pickle
import numpy as np
from typing import Tuple, Dict

MODEL_DIR = os.path.join(os.path.dirname(__file__), "models")


def load_model():
    """Load classifier, scaler, and feature columns from disk."""
    rf_path   = os.path.join(MODEL_DIR, "rf_model.pkl")
    sc_path   = os.path.join(MODEL_DIR, "scaler.pkl")
    fc_path   = os.path.join(MODEL_DIR, "feature_cols.pkl")

    if not all(os.path.exists(p) for p in [rf_path, sc_path, fc_path]):
        raise FileNotFoundError(
            "Trained model not found. Run train_model.py first."
        )

    with open(rf_path, "rb") as f:
        clf = pickle.load(f)
    with open(sc_path, "rb") as f:
        scaler = pickle.load(f)
    with open(fc_path, "rb") as f:
        feature_cols = pickle.load(f)

    return clf, scaler, feature_cols


def compute_risk_score(feature_vector: dict, proba: float) -> Tuple[float, str, str]:
    """
    Combine ML probability with heuristic indicators for a composite risk score.
    Returns (score 0-100, level, color).
    """
    # Weighted heuristics
    heuristic = 0.0
    heuristic += min(feature_vector.get("dangerous_perm_count", 0) * 4, 20)
    heuristic += min(feature_vector.get("suspicious_api_count", 0) * 2, 20)
    heuristic += 10 if feature_vector.get("device_admin") else 0
    heuristic += 8  if feature_vector.get("accessibility_service") else 0
    heuristic += 6  if feature_vector.get("dynamic_code_loading") else 0
    heuristic += 5  if feature_vector.get("obfuscated") else 0
    heuristic += 4  if feature_vector.get("install_packages") else 0
    heuristic += 5  if feature_vector.get("sms_permission") else 0
    heuristic = min(heuristic, 50)

    ml_score = proba * 50
    score = round(ml_score + heuristic, 1)

    if score < 25:
        level, color = "LOW", "#00c896"
    elif score < 55:
        level, color = "MEDIUM", "#f0a500"
    else:
        level, color = "HIGH", "#e84040"

    return score, level, color


def get_feature_importances(clf, feature_cols: list) -> list:
    """Return top feature importances as (name, importance) pairs."""
    if not hasattr(clf, "feature_importances_"):
        return []
    importances = clf.feature_importances_
    pairs = sorted(zip(feature_cols, importances), key=lambda x: -x[1])
    return pairs[:10]


def analyze(feature_vector: dict) -> Dict:
    """Full analysis pipeline: load model → predict → score."""
    clf, scaler, feature_cols = load_model()

    # Build input array in correct column order
    X = np.array([[feature_vector.get(col, 0) for col in feature_cols]])
    X_scaled = scaler.transform(X)

    prediction = clf.predict(X_scaled)[0]           # 0=benign, 1=malicious
    proba = clf.predict_proba(X_scaled)[0][1]       # prob of malicious

    score, level, color = compute_risk_score(feature_vector, proba)
    importances = get_feature_importances(clf, feature_cols)

    return {
        "prediction": int(prediction),
        "label": "Suspicious" if prediction == 1 else "Safe",
        "malicious_probability": round(float(proba), 4),
        "risk_score": score,
        "risk_level": level,
        "risk_color": color,
        "feature_importances": importances,
    }
