import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from app.ml.features import (
    LOOKALIKE_BRANDS,
    SAFE_KNOWN_DOMAINS,
    SUSPICIOUS_TLDS,
    URGENT_KEYWORDS,
    extract_phishing_features,
)


BACKEND_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BACKEND_DIR / "ml_data"
ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"


def _build_phishing_dataset(rng: np.random.Generator) -> pd.DataFrame:
    rows: List[Dict[str, Any]] = []
    legit_paths = [
        "/docs/getting-started", "/auth/login", "/status", "/security/advisory",
        "/account/settings", "/portal/home", "/courses/curriculum", "/api/v2/health",
    ]
    email_safe_templates = [
        ("Weekly Security Digest", "Team briefing: firewall rules passed weekly review with zero critical alerts."),
        ("Monthly Invoice Paid", "Your receipt #4419 is archived inside the internal finance portal."),
        ("Team Standup Schedule", "Reminder: Friday engineering sprint sync moves to 10:30 AM IST."),
        ("Repository Merge Notice", "Pull request #182 passed automated tests and was merged to main branch."),
    ]
    phish_lures = [
        ("URGENT: Account Suspended", "Your account will be suspended within 24 hours. Verify OTP immediately via link."),
        ("Security Alert: Confirm Password", "Unauthorized login attempt detected. Click below to confirm password now."),
        ("Action Required: KYC Verification", "Verify bank KYC details immediately to avoid permanent wallet lock."),
        ("Billing Hold: Update Card", "Payment failed. Confirm invoice details and reset-now before cutoff."),
    ]

    safe_list = sorted(SAFE_KNOWN_DOMAINS)

    # 1,200 Safe URLs, Domains, and Emails
    for i in range(1200):
        dom = safe_list[i % len(safe_list)] if i % 2 == 0 else f"portal-{i % 45}.corp-example.com"
        mode = i % 3
        if mode == 0:
            sub_type = "url"
            path = legit_paths[i % len(legit_paths)]
            target = f"https://{dom}{path}"
            subj, body = "", ""
        elif mode == 1:
            sub_type = "domain"
            target = dom
            subj, body = "", ""
        else:
            sub_type = "email"
            subj, body = email_safe_templates[i % len(email_safe_templates)]
            target = f"notifications@{dom}"

        feats, text, _ = extract_phishing_features(sub_type, target, subj, body)
        rows.append({"label": 0, "sub_type": sub_type, "target": target, "text": text, "feats": feats})

    # 1,200 Dangerous Phishing / Spoofed Domain / Malicious Email samples
    brands = list(LOOKALIKE_BRANDS.keys())
    tlds = sorted(SUSPICIOUS_TLDS)
    for i in range(1200):
        brand = brands[i % len(brands)]
        spoof = LOOKALIKE_BRANDS[brand][i % len(LOOKALIKE_BRANDS[brand])]
        tld = tlds[i % len(tlds)]
        kw1 = URGENT_KEYWORDS[i % len(URGENT_KEYWORDS)]
        kw2 = URGENT_KEYWORDS[(i + 5) % len(URGENT_KEYWORDS)]
        mode = i % 4
        if mode == 0:
            sub_type = "url"
            scheme = "http://" if i % 2 == 0 else "https://"
            target = f"{scheme}{spoof}-login-verify.{tld}/{kw1}/{kw2}?session={1000 + i}"
            subj, body = "", ""
        elif mode == 1:
            sub_type = "url"
            ip = f"185.{100 + (i % 120)}.{10 + (i % 200)}.{2 + (i % 240)}"
            target = f"http://{ip}/verify/account@{brand}-security.com/{kw1}"
            subj, body = "", ""
        elif mode == 2:
            sub_type = "domain"
            target = f"xn--{spoof}-{kw1}.{tld}" if i % 3 == 0 else f"secure-{brand}-{kw1}-update.{tld}"
            subj, body = "", ""
        else:
            sub_type = "email"
            subj, body = phish_lures[i % len(phish_lures)]
            target = f"alert@{spoof}-support.{tld}"
            body = f"{body} Open http://{spoof}-auth.{tld}/{kw1} immediately."

        feats, text, _ = extract_phishing_features(sub_type, target, subj, body)
        rows.append({"label": 1, "sub_type": sub_type, "target": target, "text": text, "feats": feats})

    rng.shuffle(rows)
    return pd.DataFrame(rows)


def _build_intrusion_dataset(rng: np.random.Generator) -> pd.DataFrame:
    rows: List[Dict[str, Any]] = []
    normal_services = ["http", "https", "dns", "ssh", "smtp"]

    # Normal traffic (1,400 samples)
    for _ in range(1400):
        proto = rng.choice(["tcp", "udp"], p=[0.75, 0.25])
        srv = str(rng.choice(normal_services))
        rows.append({
            "duration": float(rng.uniform(0.1, 18.0)),
            "protocol_type": str(proto),
            "service": srv,
            "src_bytes": float(rng.integers(120, 4800)),
            "dst_bytes": float(rng.integers(250, 24000)),
            "count": int(rng.integers(1, 22)),
            "srv_count": int(rng.integers(1, 18)),
            "serror_rate": float(rng.uniform(0.0, 0.06)),
            "rerror_rate": float(rng.uniform(0.0, 0.06)),
            "same_srv_rate": float(rng.uniform(0.75, 1.0)),
            "dst_host_count": int(rng.integers(1, 35)),
            "failed_logins": 0,
            "port_scan_ratio": float(rng.uniform(0.0, 0.08)),
            "label": "Normal",
        })

    # DoS / SYN Flood (550 samples)
    for _ in range(550):
        rows.append({
            "duration": float(rng.uniform(0.0, 2.0)),
            "protocol_type": str(rng.choice(["tcp", "icmp"], p=[0.7, 0.3])),
            "service": str(rng.choice(["http", "private", "ecr_i"])),
            "src_bytes": float(rng.integers(0, 64)),
            "dst_bytes": float(rng.integers(0, 40)),
            "count": int(rng.integers(180, 510)),
            "srv_count": int(rng.integers(150, 500)),
            "serror_rate": float(rng.uniform(0.72, 1.0)),
            "rerror_rate": float(rng.uniform(0.0, 0.35)),
            "same_srv_rate": float(rng.uniform(0.85, 1.0)),
            "dst_host_count": int(rng.integers(180, 255)),
            "failed_logins": 0,
            "port_scan_ratio": float(rng.uniform(0.02, 0.2)),
            "label": "DoS",
        })

    # Probe / Port Scan (450 samples)
    for _ in range(450):
        rows.append({
            "duration": float(rng.uniform(0.0, 4.0)),
            "protocol_type": str(rng.choice(["tcp", "udp"])),
            "service": str(rng.choice(["private", "other", "http", "ssh"])),
            "src_bytes": float(rng.integers(20, 220)),
            "dst_bytes": float(rng.integers(0, 120)),
            "count": int(rng.integers(45, 240)),
            "srv_count": int(rng.integers(1, 8)),
            "serror_rate": float(rng.uniform(0.15, 0.75)),
            "rerror_rate": float(rng.uniform(0.35, 0.95)),
            "same_srv_rate": float(rng.uniform(0.02, 0.25)),
            "dst_host_count": int(rng.integers(120, 255)),
            "failed_logins": 0,
            "port_scan_ratio": float(rng.uniform(0.65, 1.0)),
            "label": "Probe / Port Scan",
        })

    # Brute Force (350 samples)
    for _ in range(350):
        rows.append({
            "duration": float(rng.uniform(1.0, 25.0)),
            "protocol_type": "tcp",
            "service": str(rng.choice(["ssh", "ftp", "rdp", "http"])),
            "src_bytes": float(rng.integers(250, 2600)),
            "dst_bytes": float(rng.integers(180, 1800)),
            "count": int(rng.integers(25, 140)),
            "srv_count": int(rng.integers(20, 130)),
            "serror_rate": float(rng.uniform(0.05, 0.3)),
            "rerror_rate": float(rng.uniform(0.25, 0.8)),
            "same_srv_rate": float(rng.uniform(0.85, 1.0)),
            "dst_host_count": int(rng.integers(1, 20)),
            "failed_logins": int(rng.integers(5, 35)),
            "port_scan_ratio": float(rng.uniform(0.0, 0.15)),
            "label": "Brute Force",
        })

    # Privilege Escalation / R2L Payload (250 samples)
    for _ in range(250):
        rows.append({
            "duration": float(rng.uniform(12.0, 180.0)),
            "protocol_type": "tcp",
            "service": str(rng.choice(["ssh", "telnet", "http", "smb"])),
            "src_bytes": float(rng.integers(8000, 95000)),
            "dst_bytes": float(rng.integers(15000, 180000)),
            "count": int(rng.integers(2, 18)),
            "srv_count": int(rng.integers(1, 10)),
            "serror_rate": float(rng.uniform(0.0, 0.12)),
            "rerror_rate": float(rng.uniform(0.0, 0.15)),
            "same_srv_rate": float(rng.uniform(0.5, 1.0)),
            "dst_host_count": int(rng.integers(1, 12)),
            "failed_logins": int(rng.integers(1, 6)),
            "port_scan_ratio": float(rng.uniform(0.05, 0.3)),
            "label": "Privilege Escalation",
        })

    df = pd.DataFrame(rows).sample(frac=1.0, random_state=42).reset_index(drop=True)
    return df


def _build_log_anomaly_dataset(rng: np.random.Generator) -> pd.DataFrame:
    rows: List[Dict[str, Any]] = []

    # Normal behavior (1,300)
    for _ in range(1300):
        rows.append({
            "failed_login_streak": int(rng.choice([0, 0, 0, 1, 2])),
            "hour_of_day": int(rng.integers(8, 20)),
            "geo_velocity_kmh": float(rng.uniform(0, 65)),
            "sudo_attempts": int(rng.choice([0, 0, 1])),
            "command_risk_score": 0.0,
            "bytes_out_mb": float(rng.uniform(0.2, 24.0)),
            "is_new_device": int(rng.choice([0, 0, 0, 1])),
            "error_rate_5m": float(rng.uniform(0.0, 0.08)),
            "label": "Normal",
        })

    # Brute Force auth logs (350)
    for _ in range(350):
        rows.append({
            "failed_login_streak": int(rng.integers(6, 45)),
            "hour_of_day": int(rng.integers(0, 24)),
            "geo_velocity_kmh": float(rng.uniform(10, 240)),
            "sudo_attempts": int(rng.integers(0, 2)),
            "command_risk_score": float(rng.choice([0.0, 1.0])),
            "bytes_out_mb": float(rng.uniform(0.5, 15.0)),
            "is_new_device": int(rng.choice([0, 1])),
            "error_rate_5m": float(rng.uniform(0.35, 0.92)),
            "label": "Brute Force",
        })

    # Impossible Travel / Anomalous Access (300)
    for _ in range(300):
        rows.append({
            "failed_login_streak": int(rng.integers(1, 6)),
            "hour_of_day": int(rng.choice([0, 1, 2, 3, 4, 22, 23])),
            "geo_velocity_kmh": float(rng.uniform(680, 4200)),
            "sudo_attempts": int(rng.integers(0, 2)),
            "command_risk_score": float(rng.choice([0.0, 2.0])),
            "bytes_out_mb": float(rng.uniform(4.0, 75.0)),
            "is_new_device": 1,
            "error_rate_5m": float(rng.uniform(0.1, 0.45)),
            "label": "Log Anomaly",
        })

    # Privilege Escalation / Suspicious Shell (300)
    for _ in range(300):
        rows.append({
            "failed_login_streak": int(rng.integers(1, 8)),
            "hour_of_day": int(rng.choice([0, 1, 2, 3, 21, 22, 23, 14])),
            "geo_velocity_kmh": float(rng.uniform(5, 300)),
            "sudo_attempts": int(rng.integers(3, 14)),
            "command_risk_score": float(rng.uniform(3.0, 10.0)),
            "bytes_out_mb": float(rng.uniform(5.0, 110.0)),
            "is_new_device": int(rng.choice([0, 1])),
            "error_rate_5m": float(rng.uniform(0.18, 0.65)),
            "label": "Privilege Escalation",
        })

    # Data Exfiltration (250)
    for _ in range(250):
        rows.append({
            "failed_login_streak": int(rng.integers(0, 4)),
            "hour_of_day": int(rng.choice([0, 1, 2, 3, 4, 22, 23])),
            "geo_velocity_kmh": float(rng.uniform(20, 650)),
            "sudo_attempts": int(rng.integers(1, 6)),
            "command_risk_score": float(rng.uniform(2.0, 8.0)),
            "bytes_out_mb": float(rng.uniform(220.0, 2800.0)),
            "is_new_device": 1,
            "error_rate_5m": float(rng.uniform(0.12, 0.5)),
            "label": "Data Exfiltration",
        })

    df = pd.DataFrame(rows).sample(frac=1.0, random_state=42).reset_index(drop=True)
    return df


def train_all_models(force: bool = True) -> Dict[str, Any]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(42)

    metrics_path = ARTIFACTS_DIR / "metrics.json"
    required = [
        ARTIFACTS_DIR / "phishing_model.joblib",
        ARTIFACTS_DIR / "intrusion_model.joblib",
        ARTIFACTS_DIR / "log_anomaly_model.joblib",
        metrics_path,
    ]
    if not force and all(p.exists() for p in required):
        return json.loads(metrics_path.read_text(encoding="utf-8"))

    # 1. Phishing & Domain Model (Lexical scaler + char TF-IDF blend)
    phish_df = _build_phishing_dataset(rng)
    phish_df[["label", "sub_type", "target"]].to_csv(DATA_DIR / "phishing_dataset.csv", index=False)

    X_lex = np.vstack(phish_df["feats"].to_numpy())
    X_txt = phish_df["text"].to_numpy()
    y_phish = phish_df["label"].to_numpy()

    idx = np.arange(len(phish_df))
    idx_tr, idx_te = train_test_split(idx, test_size=0.2, random_state=42, stratify=y_phish)

    lex_model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(n_estimators=140, random_state=42)),
    ])
    lex_model.fit(X_lex[idx_tr], y_phish[idx_tr])

    txt_model = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, max_features=3000)),
        ("clf", LogisticRegression(max_iter=600, C=2.0)),
    ])
    txt_model.fit(X_txt[idx_tr], y_phish[idx_tr])

    p_prob = 0.65 * lex_model.predict_proba(X_lex[idx_te])[:, 1] + 0.35 * txt_model.predict_proba(X_txt[idx_te])[:, 1]
    p_pred = (p_prob >= 0.5).astype(int)
    phish_acc = round(float(accuracy_score(y_phish[idx_te], p_pred)), 4)
    phish_f1 = round(float(f1_score(y_phish[idx_te], p_pred)), 4)

    joblib.dump({"lex_model": lex_model, "txt_model": txt_model}, ARTIFACTS_DIR / "phishing_model.joblib")

    # 2. Network Intrusion Model
    int_df = _build_intrusion_dataset(rng)
    int_df.to_csv(DATA_DIR / "intrusion_dataset.csv", index=False)

    cat_cols = ["protocol_type", "service"]
    num_cols = [
        "duration", "src_bytes", "dst_bytes", "count", "srv_count",
        "serror_rate", "rerror_rate", "same_srv_rate", "dst_host_count",
        "failed_logins", "port_scan_ratio",
    ]
    X_int = int_df[cat_cols + num_cols]
    y_int = int_df["label"]
    X_i_tr, X_i_te, y_i_tr, y_i_te = train_test_split(X_int, y_int, test_size=0.2, random_state=42, stratify=y_int)

    int_pipeline = Pipeline([
        ("prep", ColumnTransformer([
            ("cat", OneHotEncoder(handle_unknown="ignore"), cat_cols),
            ("num", StandardScaler(), num_cols),
        ])),
        ("clf", RandomForestClassifier(n_estimators=160, random_state=42)),
    ])
    int_pipeline.fit(X_i_tr, y_i_tr)
    y_i_pred = int_pipeline.predict(X_i_te)
    int_acc = round(float(accuracy_score(y_i_te, y_i_pred)), 4)
    int_f1 = round(float(f1_score(y_i_te, y_i_pred, average="weighted")), 4)

    joblib.dump({"pipeline": int_pipeline, "feature_cols": cat_cols + num_cols}, ARTIFACTS_DIR / "intrusion_model.joblib")

    # 3. Log Anomaly Model (Supervised Classifier + IsolationForest Behavioral Baseline)
    log_df = _build_log_anomaly_dataset(rng)
    log_df.to_csv(DATA_DIR / "log_anomaly_dataset.csv", index=False)

    log_cols = [
        "failed_login_streak", "hour_of_day", "geo_velocity_kmh",
        "sudo_attempts", "command_risk_score", "bytes_out_mb",
        "is_new_device", "error_rate_5m",
    ]
    X_log = log_df[log_cols]
    y_log = log_df["label"]
    X_l_tr, X_l_te, y_l_tr, y_l_te = train_test_split(X_log, y_log, test_size=0.2, random_state=42, stratify=y_log)

    log_clf = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(n_estimators=150, random_state=42)),
    ])
    log_clf.fit(X_l_tr, y_l_tr)
    y_l_pred = log_clf.predict(X_l_te)
    log_acc = round(float(accuracy_score(y_l_te, y_l_pred)), 4)
    log_f1 = round(float(f1_score(y_l_te, y_l_pred, average="weighted")), 4)

    normal_only = log_df[log_df["label"] == "Normal"][log_cols]
    iso_forest = Pipeline([
        ("scaler", StandardScaler()),
        ("iso", IsolationForest(contamination=0.05, random_state=42)),
    ])
    iso_forest.fit(normal_only)

    joblib.dump(
        {"classifier": log_clf, "isolation_forest": iso_forest, "feature_cols": log_cols},
        ARTIFACTS_DIR / "log_anomaly_model.joblib",
    )

    metrics = {
        "phishing": {
            "dataset": "phishing_dataset.csv (PhishTank/UCI schema)",
            "samples": int(len(phish_df)),
            "accuracy": phish_acc,
            "f1_score": phish_f1,
            "algorithm": "Lexical RandomForest + Char-Ngram TF-IDF LogisticRegression",
        },
        "intrusion": {
            "dataset": "intrusion_dataset.csv (NSL-KDD/CIC-IDS schema)",
            "samples": int(len(int_df)),
            "accuracy": int_acc,
            "f1_score": int_f1,
            "algorithm": "ColumnTransformer + RandomForestClassifier",
        },
        "log_anomaly": {
            "dataset": "log_anomaly_dataset.csv (Auth/Endpoint/Host schema)",
            "samples": int(len(log_df)),
            "accuracy": log_acc,
            "f1_score": log_f1,
            "algorithm": "RandomForestClassifier + IsolationForest Outlier Scorer",
        },
    }
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    summary = train_all_models(force=True)
    print(json.dumps(summary, indent=2))
