import math
import re
from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import urlparse


LOOKALIKE_BRANDS = {
    "paypal": ["paypa1", "paypai", "paypa-l", "papyal"],
    "microsoft": ["micros0ft", "rnicrosoft", "mircosoft", "microsft"],
    "google": ["g00gle", "gooogle", "go0gle", "goog1e"],
    "amazon": ["amaz0n", "arnazon", "amzon", "amazn"],
    "apple": ["app1e", "appl3", "appie"],
    "netflix": ["netf1ix", "netfllx", "netf1x"],
    "sbi": ["onlinesbi-kyc", "sbi-verify", "sb1"],
    "hdfc": ["hdfcbank-kyc", "hdfc-secure", "hdfc0"],
    "github": ["githuh", "g1thub", "git-hub"],
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "cfd", "click", "link", "work", "ru", "buzz"
}

URGENT_KEYWORDS = [
    "verify", "suspend", "suspended", "urgent", "immediately", "password", "otp",
    "locked", "unauthorized", "confirm", "billing", "invoice", "wallet", "kyc",
    "security-alert", "reset-now", "login-update", "wire", "claim", "reward",
    "bank", "secure-account", "action required", "expire", "24 hours",
]

SAFE_KNOWN_DOMAINS = {
    "google.com", "microsoft.com", "github.com", "python.org", "wikipedia.org",
    "mozilla.org", "cloudflare.com", "ihrd.ac.in", "kerala.gov.in", "apple.com",
    "amazon.com", "paypal.com", "stackoverflow.com", "scikit-learn.org",
}

SUSPICIOUS_COMMAND_PATTERNS = [
    (r"\b(curl|wget)\b.+\|\s*(sh|bash)\b", 4, "Piped remote script download/execution (curl/wget | bash)"),
    (r"\b(nc|ncat|netcat)\s+-[el]", 4, "Potential reverse shell listener or outbound netcat tunnel"),
    (r"/etc/shadow|/etc/passwd|mimikatz|lsass", 5, "Credential store or LSASS secret extraction attempt"),
    (r"\b(chmod\s+777|useradd|usermod\s+-aG\s+sudo)\b", 3, "Privilege modification or unauthorized sudo escalation"),
    (r"\b(base64\s+-d|powershell\s+-enc|-encodedcommand)\b", 4, "Obfuscated/encoded payload execution"),
    (r"\b(scp|rsync|tar\s+cf|rclone)\b.+(tmp|backup|dump|\.sql|\.tar)", 3, "Bulk staging or archive exfiltration command"),
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_domain(target_value: str) -> str:
    raw = target_value.strip().lower()
    if "@" in raw and "://" not in raw and "/" not in raw:
        raw = raw.split("@", 1)[1]
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        parsed = urlparse("https://" + raw.split()[0])
        host = parsed.hostname or raw.split("/")[0]
    return host.strip(".").lower()


def extract_phishing_features(
    submission_type: str,
    target_value: str,
    email_subject: str = "",
    email_body: str = "",
) -> Tuple[List[float], str, List[str]]:
    """
    Returns (numeric_features, combined_text_for_tfidf, human_readable_signals).
    Matches exact fixed feature order for training and inference.
    """
    target = (target_value or "").strip()
    combined = f"{target} {email_subject} {email_body}".strip()
    lower_all = combined.lower()
    domain = extract_domain(target)

    url_len = float(min(len(target), 300))
    dot_count = float(target.count("."))
    hyphen_count = float(domain.count("-"))
    digit_count = float(sum(ch.isdigit() for ch in domain))
    has_ip = 1.0 if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", target) else 0.0
    has_at_in_url = 1.0 if ("@" in target and submission_type != "email") else 0.0
    is_plain_http = 1.0 if target.lower().startswith("http://") else 0.0
    has_punycode = 1.0 if "xn--" in domain else 0.0
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
    subdomain_depth = float(max(0, len([p for p in domain.split(".") if p]) - 2))
    keyword_hits = float(sum(1 for kw in URGENT_KEYWORDS if kw in lower_all))
    entropy = round(shannon_entropy(domain), 3)

    lookalike_hit = 0.0
    matched_lookalike = ""
    for brand, spoofs in LOOKALIKE_BRANDS.items():
        if any(sp in domain for sp in spoofs):
            lookalike_hit = 1.0
            matched_lookalike = brand
            break
        # Brand name placed as subdomain prefix/hyphen trap on unrelated TLD
        if brand in domain and not any(domain == sd or domain.endswith("." + sd) for sd in SAFE_KNOWN_DOMAINS):
            if "-" in domain or suspicious_tld > 0 or subdomain_depth >= 2:
                lookalike_hit = 1.0
                matched_lookalike = brand
                break

    is_known_safe = 1.0 if any(domain == sd or domain.endswith("." + sd) for sd in SAFE_KNOWN_DOMAINS) else 0.0
    is_email_sender_mismatch = 1.0 if (
        submission_type == "email"
        and keyword_hits >= 2
        and (suspicious_tld > 0 or lookalike_hit > 0 or "http://" in lower_all)
    ) else 0.0

    numeric = [
        url_len,
        dot_count,
        hyphen_count,
        digit_count,
        has_ip,
        has_at_in_url,
        is_plain_http,
        has_punycode,
        suspicious_tld,
        subdomain_depth,
        keyword_hits,
        entropy,
        lookalike_hit,
        is_known_safe,
        is_email_sender_mismatch,
    ]

    reasons: List[str] = []
    if lookalike_hit > 0:
        reasons.append(f"Lookalike brand spoofing detected targeting '{matched_lookalike}' in domain '{domain}'.")
    if has_ip > 0:
        reasons.append("Raw IPv4 host used directly instead of a verified organizational domain.")
    if suspicious_tld > 0:
        reasons.append(f"High-risk top-level domain '.{tld}' frequently linked with disposable phishing kits.")
    if has_punycode > 0:
        reasons.append("Punycode (IDN homograph) encoding detected in domain name.")
    if has_at_in_url > 0:
        reasons.append("URL contains '@' obfuscation designed to mask the real destination host.")
    if is_plain_http > 0 and keyword_hits >= 1:
        reasons.append("Unencrypted HTTP transport combined with credential or account verification lure.")
    if keyword_hits >= 2:
        reasons.append(f"Urgent social-engineering phrasing detected ({int(keyword_hits)} phishing indicators).")
    if hyphen_count >= 2 or subdomain_depth >= 2:
        reasons.append("Deceptively chained subdomains or hyphenated host structure.")
    if not reasons and is_known_safe > 0:
        reasons.append(f"Domain '{domain}' matches known trusted infrastructure with clean lexical structure.")
    elif not reasons:
        reasons.append("No high-risk lexical phishing patterns, homographs, or urgent lures detected.")

    return numeric, combined, reasons


def extract_log_features(
    message: str,
    event_type: str = "system_log",
    log_level: str = "INFO",
    hour_of_day: int = 14,
    failed_login_streak: int | None = None,
    geo_velocity_kmh: float | None = None,
    sudo_attempts: int | None = None,
    bytes_out_mb: float | None = None,
    is_new_device: int | None = None,
    error_rate_5m: float | None = None,
) -> Tuple[List[float], List[str]]:
    lower = f"{event_type} {log_level} {message}".lower()
    reasons: List[str] = []

    cmd_score = 0.0
    for pattern, weight, desc in SUSPICIOUS_COMMAND_PATTERNS:
        if re.search(pattern, lower):
            cmd_score += weight
            reasons.append(desc)

    if failed_login_streak is None:
        m = re.search(r"(\d+)\s*(?:failed|invalid|bad)\s*(?:password|login|auth)", lower)
        if m:
            failed_login_streak = int(m.group(1))
        elif any(tok in lower for tok in ("failed password", "authentication failure", "invalid user", "brute force", "401 unauthorized")):
            failed_login_streak = 8 if log_level in ("ERROR", "CRITICAL") else 4
        else:
            failed_login_streak = 0

    if geo_velocity_kmh is None:
        m = re.search(r"(\d+(?:\.\d+)?)\s*km/?h", lower)
        if m:
            geo_velocity_kmh = float(m.group(1))
        elif any(tok in lower for tok in ("impossible travel", "foreign ip", "anomalous country", "vpn tor exit")):
            geo_velocity_kmh = 1850.0
        else:
            geo_velocity_kmh = 15.0

    if sudo_attempts is None:
        if "sudo" in lower or "privilege" in lower or "root" in lower or "whoami" in lower:
            sudo_attempts = 4 if log_level in ("WARN", "ERROR", "CRITICAL") else 1
        else:
            sudo_attempts = 0

    if bytes_out_mb is None:
        m_mb = re.search(r"(\d+(?:\.\d+)?)\s*mb\b", lower)
        m_gb = re.search(r"(\d+(?:\.\d+)?)\s*gb\b", lower)
        if m_gb:
            bytes_out_mb = float(m_gb.group(1)) * 1024.0
        elif m_mb:
            bytes_out_mb = float(m_mb.group(1))
        elif any(tok in lower for tok in ("exfil", "bulk download", "dump.sql", "outbound transfer spike")):
            bytes_out_mb = 480.0
        else:
            bytes_out_mb = 3.5

    if is_new_device is None:
        is_new_device = 1 if any(tok in lower for tok in ("new device", "unrecognized host", "unknown endpoint", "unmanaged")) else 0

    if error_rate_5m is None:
        if log_level == "CRITICAL":
            error_rate_5m = 0.78
        elif log_level == "ERROR":
            error_rate_5m = 0.48
        elif log_level == "WARN":
            error_rate_5m = 0.22
        else:
            error_rate_5m = 0.02

    off_hours = 1.0 if (hour_of_day < 6 or hour_of_day >= 22) else 0.0

    if failed_login_streak >= 5:
        reasons.append(f"Repeated authentication failures detected ({failed_login_streak} attempts).")
    if geo_velocity_kmh >= 500:
        reasons.append(f"Impossible travel velocity detected ({geo_velocity_kmh:.0f} km/h between logins).")
    if sudo_attempts >= 3:
        reasons.append(f"Elevated privilege escalation attempts ({sudo_attempts} sudo/admin actions).")
    if bytes_out_mb >= 150:
        reasons.append(f"Unusually large outbound transfer volume ({bytes_out_mb:.1f} MB).")
    if off_hours > 0 and (failed_login_streak >= 3 or sudo_attempts >= 2 or bytes_out_mb >= 100):
        reasons.append(f"Sensitive activity occurred outside business hours (hour {hour_of_day:02d}:00).")
    if is_new_device == 1 and (failed_login_streak >= 2 or geo_velocity_kmh >= 300):
        reasons.append("Activity originated from an unrecognized/unmanaged endpoint.")

    features = [
        float(failed_login_streak),
        float(hour_of_day),
        float(geo_velocity_kmh),
        float(sudo_attempts),
        float(cmd_score),
        float(bytes_out_mb),
        float(is_new_device),
        float(error_rate_5m),
    ]
    return features, reasons
