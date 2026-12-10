from functools import lru_cache
from typing import Any, Dict, List
import joblib
import numpy as np
import pandas as pd

from app.ml.features import extract_log_features, extract_phishing_features
from app.ml.train_models import ARTIFACTS_DIR, train_all_models


@lru_cache
def _load_bundle(name: str) -> Dict[str, Any]:
    path = ARTIFACTS_DIR / f"{name}.joblib"
    if not path.exists():
        train_all_models(force=False)
    return joblib.load(path)


def get_model_metrics() -> Dict[str, Any]:
    return train_all_models(force=False)


def predict_phishing(
    submission_type: str,
    target_value: str,
    email_subject: str = "",
    email_body: str = "",
) -> Dict[str, Any]:
    bundle = _load_bundle("phishing_model")
    feats, text, reasons = extract_phishing_features(submission_type, target_value, email_subject, email_body)
    X_lex = np.array([feats], dtype=float)

    prob_lex = float(bundle["lex_model"].predict_proba(X_lex)[0, 1])
    prob_txt = float(bundle["txt_model"].predict_proba([text])[0, 1])
    prob = 0.65 * prob_lex + 0.35 * prob_txt

    # Safeguard obvious trusted root domains unless active phishing lure inside email body
    if feats[13] > 0 and feats[14] == 0 and feats[10] == 0:
        prob = min(prob, 0.14)
    # Boost if clear brand lookalike OR IP-in-URL + urgency
    if feats[12] > 0 or (feats[4] > 0 and feats[10] >= 1):
        prob = max(prob, 0.86)

    risk_score = int(round(max(1.0, min(99.0, prob * 100.0))))
    confidence = int(round(max(55.0, min(99.0, abs(prob - 0.5) * 200.0 + 48.0))))

    if risk_score >= 70:
        verdict = "dangerous"
    elif risk_score >= 40:
        verdict = "suspicious"
    else:
        verdict = "safe"

    return {
        "module": "phishing",
        "attack_type": "Phishing" if verdict != "safe" else "Benign",
        "verdict": verdict,
        "risk_score": risk_score,
        "confidence": confidence,
        "reasons": reasons,
        "evidence": {
            "submission_type": submission_type,
            "target_value": target_value,
            "model_prob_lexical": round(prob_lex, 4),
            "model_prob_text": round(prob_txt, 4),
        },
    }


def predict_intrusion(payload: Dict[str, Any]) -> Dict[str, Any]:
    bundle = _load_bundle("intrusion_model")
    cols = bundle["feature_cols"]
    row = {col: payload.get(col, 0) for col in cols}
    df = pd.DataFrame([row])

    clf = bundle["pipeline"]
    proba = clf.predict_proba(df)[0]
    classes = list(clf.classes_)
    best_idx = int(np.argmax(proba))
    predicted_label = str(classes[best_idx])
    prob_best = float(proba[best_idx])

    normal_idx = classes.index("Normal") if "Normal" in classes else None
    normal_prob = float(proba[normal_idx]) if normal_idx is not None else 0.0
    attack_prob = max(0.0, min(1.0, 1.0 - normal_prob))

    reasons: List[str] = []
    if float(row["serror_rate"]) >= 0.45 or int(row["count"]) >= 120:
        reasons.append(f"High connection volume ({int(row['count'])}) with SYN error rate {float(row['serror_rate']):.2f}.")
    if float(row["port_scan_ratio"]) >= 0.45 or float(row["same_srv_rate"]) <= 0.3:
        reasons.append(f"Multi-port scanning spread across services (port_scan_ratio={float(row['port_scan_ratio']):.2f}).")
    if int(row["failed_logins"]) >= 4:
        reasons.append(f"Repeated failed authentication attempts in flow ({int(row['failed_logins'])} failures).")
    if float(row["src_bytes"]) >= 6000 or float(row["dst_bytes"]) >= 25000:
        reasons.append(f"Elevated payload transfer ({int(row['src_bytes'])}B in / {int(row['dst_bytes'])}B out).")

    is_intrusion = predicted_label != "Normal" and attack_prob >= 0.42
    risk_score = int(round(max(4.0, min(99.0, attack_prob * 100.0))))
    if not is_intrusion and attack_prob < 0.35:
        predicted_label = "Normal"
        if not reasons:
            reasons.append("Network flow matches normal baseline traffic parameters.")
    elif not reasons:
        reasons.append(f"Flow telemetry matches {predicted_label} network signature.")

    confidence = int(round(max(55.0, min(99.0, prob_best * 100.0))))
    return {
        "module": "intrusion",
        "is_intrusion": is_intrusion,
        "attack_type": predicted_label,
        "risk_score": risk_score,
        "confidence": confidence,
        "reasons": reasons,
        "evidence": {
            "protocol_type": row["protocol_type"],
            "service": row["service"],
            "count": int(row["count"]),
            "serror_rate": float(row["serror_rate"]),
            "port_scan_ratio": float(row["port_scan_ratio"]),
            "failed_logins": int(row["failed_logins"]),
        },
    }


def predict_log_anomaly(payload: Dict[str, Any]) -> Dict[str, Any]:
    bundle = _load_bundle("log_anomaly_model")
    cols = bundle["feature_cols"]
    feats, reasons = extract_log_features(
        message=str(payload.get("message", "")),
        event_type=str(payload.get("event_type", "system_log")),
        log_level=str(payload.get("log_level", "INFO")),
        hour_of_day=int(payload.get("hour_of_day", 14)),
        failed_login_streak=payload.get("failed_login_streak"),
        geo_velocity_kmh=payload.get("geo_velocity_kmh"),
        sudo_attempts=payload.get("sudo_attempts"),
        bytes_out_mb=payload.get("bytes_out_mb"),
        is_new_device=payload.get("is_new_device"),
        error_rate_5m=payload.get("error_rate_5m"),
    )

    df = pd.DataFrame([dict(zip(cols, feats))])
    clf = bundle["classifier"]
    proba = clf.predict_proba(df)[0]
    classes = list(clf.classes_)
    best_idx = int(np.argmax(proba))
    predicted_label = str(classes[best_idx])
    prob_best = float(proba[best_idx])

    normal_idx = classes.index("Normal") if "Normal" in classes else None
    normal_prob = float(proba[normal_idx]) if normal_idx is not None else 0.0
    supervised_risk = 1.0 - normal_prob

    iso = bundle["isolation_forest"]
    # decision_function < 0 indicates behavioral outlier vs normal training cluster
    iso_score = float(iso.decision_function(df)[0])
    iso_outlier = iso.predict(df)[0] == -1
    outlier_boost = 0.22 if iso_outlier or iso_score < -0.05 else 0.0

    combined_risk = min(0.99, max(0.03, supervised_risk * 0.85 + outlier_boost))
    is_anomalous = (predicted_label != "Normal" and combined_risk >= 0.45) or (iso_outlier and combined_risk >= 0.52)

    if is_anomalous and predicted_label == "Normal":
        predicted_label = "Log Anomaly"
        reasons.append("Behavioral baseline model flagged event as an out-of-distribution anomaly.")
    elif not is_anomalous and not reasons:
        reasons.append("Log telemetry aligns with normal user and host behavior.")

    risk_score = int(round(combined_risk * 100.0))
    confidence = int(round(max(58.0, min(99.0, prob_best * 100.0))))

    return {
        "module": "log_anomaly",
        "is_anomalous": is_anomalous,
        "attack_type": predicted_label,
        "risk_score": risk_score,
        "confidence": confidence,
        "reasons": reasons,
        "evidence": dict(zip(cols, [round(float(x), 3) for x in feats])) | {"isolation_outlier": bool(iso_outlier)},
    }
