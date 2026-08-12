import json
import re
from pathlib import Path

import joblib

from config import MODEL_PATH, MODEL_METADATA_PATH, ML_HIGH_THRESHOLD, ML_MEDIUM_THRESHOLD

RULES = [
    (r"(?i)\bunion\s+(?:all\s+)?select\b", "UNION SELECT", 0.95),
    (r"(?i)(?:'|\"|\))\s*or\s+(?:'|\"|\d)", "OR-based injection", 0.90),
    (r"(?i)(?:'|\"|\))\s*and\s+(?:'|\"|\d)", "AND-based injection", 0.82),
    (r"(?i)\bor\s+1\s*=\s*1\b", "Boolean expression", 0.95),
    (r"(?i)\band\s+1\s*=\s*1\b", "Boolean expression", 0.90),
    (r"(?i)\b(drop|alter|truncate)\s+(table|database)\b", "Destructive SQL keyword", 0.98),
    (r"(?i)\b(exec|execute)\s*\(", "Command execution", 0.95),
    (r"(?i)\b(sleep|benchmark)\s*\(", "Time-based SQL function", 0.92),
    (r"(?i)--\s", "SQL comment", 0.85),
    (r"(?i)/\*.*?\*/", "Block SQL comment", 0.88),
]

_model = None

def load_model():
    global _model
    if _model is None and MODEL_PATH.exists():
        _model = joblib.load(MODEL_PATH)
    return _model

def rule_detect(value):
    text = str(value or "")
    for pattern, name, score in RULES:
        if re.search(pattern, text):
            return {"detected": True, "type": name, "score": score}
    return {"detected": False, "type": "NONE", "score": 0.0}

def ml_detect(value):
    model = load_model()
    if model is None:
        return {"available": False, "probability": 0.0, "label": "UNKNOWN"}

    text = str(value or "")
    probability = float(model.predict_proba([text])[0][1])
    label = "SQL_INJECTION" if probability >= 0.5 else "NORMAL"
    return {"available": True, "probability": probability, "label": label}

def heuristic_anomaly(value):
    text = str(value or "")
    # Simple anomaly score for demo telemetry; lower means more unusual.
    length_factor = min(len(text) / 120.0, 1.0)
    special_factor = min(len(re.findall(r"['\";()=]", text)) / 10.0, 1.0)
    keyword_factor = min(len(re.findall(
        r"(?i)\b(select|union|where|from|or|and|drop|insert|update|delete)\b",
        text
    )) / 5.0, 1.0)
    score = 0.2 - (0.45 * length_factor + 0.35 * special_factor + 0.40 * keyword_factor)
    return max(-1.0, min(1.0, score))

def analyze(value):
    rules = rule_detect(value)
    ml = ml_detect(value)
    anomaly = heuristic_anomaly(value)

    ml_probability = ml["probability"] if ml["available"] else 0.0

    if rules["detected"]:
        detection_type = rules["type"]
        severity = "HIGH"
        risk = max(rules["score"], ml_probability)
    elif ml_probability >= ML_HIGH_THRESHOLD:
        detection_type = "ML: SQL Injection"
        severity = "HIGH"
        risk = ml_probability
    elif ml_probability >= ML_MEDIUM_THRESHOLD or anomaly < -0.10:
        detection_type = "ML/Anomaly: Suspicious Input"
        severity = "MEDIUM"
        risk = max(ml_probability, 0.60)
    else:
        detection_type = "NORMAL"
        severity = "LOW"
        risk = ml_probability

    return {
        "detected": severity in ("HIGH", "MEDIUM"),
        "detection_type": detection_type,
        "severity": severity,
        "risk_score": round(float(risk), 4),
        "ml_probability": round(float(ml_probability), 4),
        "anomaly_score": round(float(anomaly), 4),
        "rule_score": rules["score"],
    }

def model_metadata():
    if MODEL_METADATA_PATH.exists():
        return json.loads(MODEL_METADATA_PATH.read_text(encoding="utf-8"))
    return {}
