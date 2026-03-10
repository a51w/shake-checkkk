import re
import math
from collections import Counter
from urllib.parse import urlparse


def extract_features(url):
    """
    ดึง features จาก URL สำหรับตรวจจับ Phishing
    
    Returns:
        features (dict)  — ใช้แสดงผลใน popup
        feature_vector (list) — ใช้กับ ML model (ลำดับตาม FEATURE_NAMES)
    """

    features = {}

    parsed   = urlparse(url)
    domain   = parsed.netloc.lower()
    path     = parsed.path.lower()
    query    = parsed.query.lower()
    url_low  = url.lower()
    hostname = parsed.hostname or ""

    # ─────────────────────────────────────────────────
    # กลุ่มที่ 1 : เหมือนโค้ดเดิม (แต่ปรับให้แม่นขึ้น)
    # ─────────────────────────────────────────────────

    # 1. IP address แทนโดเมน
    features["has_ip"] = bool(
        re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname)
    )

    # 2. @ symbol ใน URL
    features["has_at"] = "@" in url

    # 3. URL ยาวเกิน 80 ตัวอักษร
    features["long_url"] = len(url) > 80

    # 4. dots มากเกิน (subdomain ลึก)
    features["many_dots"] = domain.count(".") > 3

    # 5. suspicious keywords (ขยายจากเดิม)
    suspicious_words = [
        "login", "secure", "verify", "account", "update",
        "bank", "free", "bonus", "casino", "torrent",
        "signin", "password", "confirm", "paypal", "apple",
        "microsoft", "google", "amazon", "ebay", "support",
        "winner", "lucky", "click", "limited", "offer",
        "billing", "suspend", "urgent", "wallet", "recover"
    ]
    features["suspicious_word"] = any(
        word in url_low for word in suspicious_words
    )

    # ─────────────────────────────────────────────────
    # กลุ่มที่ 2 : URL Structure
    # ─────────────────────────────────────────────────

    # 6. ใช้ HTTPS หรือไม่
    features["use_https"] = parsed.scheme == "https"

    # 7. ความยาว URL (ตัวเลข ไม่ใช่ bool)
    features["url_length"] = len(url)

    # 8. ความยาว hostname
    features["hostname_length"] = len(hostname)

    # 9. จำนวน - ใน domain (มากเกิน 2 น่าสงสัย)
    features["hyphen_count"] = domain.count("-")
    features["has_many_hyphens"] = domain.count("-") > 2

    # 10. มี // ใน path (redirect trick)
    features["has_double_slash"] = "//" in path

    # 11. มี port ผิดปกติ
    features["has_port"] = parsed.port is not None

    # 12. จำนวน query parameters
    features["query_param_count"] = len(
        [p for p in query.split("&") if p]
    ) if query else 0

    # ─────────────────────────────────────────────────
    # กลุ่มที่ 3 : Domain Analysis
    # ─────────────────────────────────────────────────

    # 13. TLD ผิดปกติ
    SUSPICIOUS_TLDS = {
        ".xyz", ".top", ".club", ".online", ".site",
        ".tk",  ".ml",  ".ga",  ".cf",  ".gq",
        ".win", ".loan", ".work", ".click", ".download",
        ".zip", ".review", ".country"
    }
    features["suspicious_tld"] = any(
        hostname.endswith(tld) for tld in SUSPICIOUS_TLDS
    )

    # 14. URL Shortener
    SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl",
        "ow.ly", "is.gd", "buff.ly", "short.link",
        "rebrand.ly", "tiny.cc", "bl.ink"
    }
    features["is_shortened"] = any(s in hostname for s in SHORTENERS)

    # 15. Subdomain depth
    parts = hostname.split(".")
    features["subdomain_depth"] = max(0, len(parts) - 2)
    features["deep_subdomain"] = len(parts) > 4

    # 16. ตัวเลขใน domain (เช่น secure123login.com)
    features["digit_in_domain"] = bool(re.search(r"\d", hostname))

    # 17. domain เลียนแบบแบรนด์
    BRANDS = ["paypal", "google", "facebook", "apple", "amazon",
              "microsoft", "netflix", "instagram", "twitter", "tiktok"]
    features["brand_in_domain"] = any(b in hostname for b in BRANDS)

    # ─────────────────────────────────────────────────
    # กลุ่มที่ 4 : Statistical / Entropy
    # ─────────────────────────────────────────────────

    # 18. Shannon entropy ของ hostname (สูง = random/มีรหัส)
    def _entropy(s):
        if not s:
            return 0.0
        freq = Counter(s)
        length = len(s)
        return -sum((c / length) * math.log2(c / length) for c in freq.values())

    features["hostname_entropy"] = round(_entropy(hostname), 4)
    features["high_entropy"] = _entropy(hostname) > 4.0

    # 19. สัดส่วนตัวเลขใน URL
    digit_ratio = sum(c.isdigit() for c in url) / max(len(url), 1)
    features["digit_ratio"] = round(digit_ratio, 4)
    features["high_digit_ratio"] = digit_ratio > 0.2

    # 20. สัดส่วนอักษรพิเศษ
    special_chars = sum(url.count(c) for c in ["%", "=", "&", "?", "#"])
    features["special_char_count"] = special_chars
    features["high_special_chars"] = special_chars > 5

    # ─────────────────────────────────────────────────
    # Rule-based Risk Score (0.0 – 1.0)
    # ─────────────────────────────────────────────────

    risk_flags = [
        features["has_ip"],
        features["has_at"],
        features["suspicious_tld"],
        features["is_shortened"],
        features["has_many_hyphens"],
        features["deep_subdomain"],
        features["brand_in_domain"] and not features["use_https"],
        features["high_entropy"],
        features["high_digit_ratio"],
        features["high_special_chars"],
        features["suspicious_word"] and not features["use_https"],
    ]
    features["rule_risk_score"] = round(sum(risk_flags) / len(risk_flags), 4)

    # ─────────────────────────────────────────────────
    # Feature vector สำหรับ ML model
    # ─────────────────────────────────────────────────

    feature_vector = [
        int(features["has_ip"]),
        int(features["has_at"]),
        int(features["long_url"]),
        int(features["many_dots"]),
        int(features["suspicious_word"]),
        int(features["use_https"]),
        features["url_length"],
        features["hostname_length"],
        features["hyphen_count"],
        int(features["has_many_hyphens"]),
        int(features["has_double_slash"]),
        int(features["has_port"]),
        features["query_param_count"],
        int(features["suspicious_tld"]),
        int(features["is_shortened"]),
        features["subdomain_depth"],
        int(features["deep_subdomain"]),
        int(features["digit_in_domain"]),
        int(features["brand_in_domain"]),
        features["hostname_entropy"],
        int(features["high_entropy"]),
        features["digit_ratio"],
        int(features["high_digit_ratio"]),
        features["special_char_count"],
        int(features["high_special_chars"]),
    ]

    return features, feature_vector


# ── ชื่อ features ตามลำดับ feature_vector ──────────────────────────────────
FEATURE_NAMES = [
    "has_ip", "has_at", "long_url", "many_dots", "suspicious_word",
    "use_https", "url_length", "hostname_length", "hyphen_count",
    "has_many_hyphens", "has_double_slash", "has_port",
    "query_param_count", "suspicious_tld", "is_shortened",
    "subdomain_depth", "deep_subdomain", "digit_in_domain",
    "brand_in_domain", "hostname_entropy", "high_entropy",
    "digit_ratio", "high_digit_ratio", "special_char_count",
    "high_special_chars",
]


# ── ทดสอบเบื้องต้น ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/secure/login?verify=account",
        "http://paypal-secure-login.xyz/confirm?user=test@gmail.com",
        "https://bit.ly/3xFreeBonus",
        "https://mail.google.com/mail/u/0/#inbox",
    ]

    for url in test_urls:
        feat, vec = extract_features(url)
        risk = feat["rule_risk_score"]
        bar  = "█" * int(risk * 20)
        label = "RISKY" if risk > 0.3 else "SAFE "
        print(f"\n[{label}]  risk={risk:.2f}  {bar}")
        print(f"  URL: {url[:70]}")
        flags = [k for k, v in feat.items()
                 if isinstance(v, bool) and v and k != "use_https"]
        if flags:
            print(f"  Flags: {', '.join(flags)}")
