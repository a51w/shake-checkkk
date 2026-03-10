from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
from feature_extractor import extract_features

app = Flask(__name__)
CORS(app)

# ── โหลด model + feature_names ────────────────────────────────────────────────
_data         = joblib.load("model.pkl")
model         = _data["model"]
FEATURE_NAMES = _data["feature_names"]
# ['url_length', 'num_dots', 'num_hyphens', 'has_at', 'has_https', 'has_ip']

print(f"✅ Model loaded | Features: {FEATURE_NAMES}")


def build_feature_vector(features_dict):
    """
    แปลง features_dict จาก extract_features() → list ที่ตรงกับ FEATURE_NAMES
    รับมือกรณีชื่อ key ต่างกันเล็กน้อยระหว่าง dataset กับ extractor
    """
    # map ชื่อ dataset → ชื่อใน features_dict
    alias = {
        "has_https": "use_https",   # dataset ใช้ has_https, extractor ใช้ use_https
        "num_dots":  "many_dots",   # dataset ใช้ num_dots (ตัวเลข)
    }

    vector = []
    for name in FEATURE_NAMES:
        key = alias.get(name, name)          # แปลงชื่อถ้ามี alias
        val = features_dict.get(key, 0)
        vector.append(int(bool(val)) if isinstance(val, bool) else val)
    return vector


@app.route("/check", methods=["POST"])
def check():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "Missing url"}), 400

    url = data["url"].strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    risk = 10

    # ── Rule-based ────────────────────────────────────────────────────────────
    suspicious_words = [
        "login", "verify", "secure", "update", "bank", "account",
        "password", "signin", "confirm", "billing", "suspend",
        "recover", "wallet", "urgent", "winner", "free-bonus"
    ]
    piracy_words = [
        "123movies", "fmovies", "putlocker", "watchfree",
        "freemovie", "hdmovie", "torrent", "pirate"
    ]
    url_low = url.lower()

    for word in suspicious_words:
        if word in url_low:
            risk += 40
            break
    for word in piracy_words:
        if word in url_low:
            risk += 30
            break
    if url.startswith("http://"):
        risk += 15

    # ── ML prediction ─────────────────────────────────────────────────────────
    features_dict, _ = extract_features(url)          # ได้ dict ครบ 25 keys
    feature_vector   = build_feature_vector(features_dict)  # เลือกแค่ที่ model ต้องการ

    prediction = model.predict([feature_vector])[0]
    if prediction == 1:
        risk += 30

    # ── Additional rules จาก features_dict ───────────────────────────────────
    if features_dict.get("has_ip"):        risk += 25
    if features_dict.get("has_at"):        risk += 20
    if features_dict.get("suspicious_tld"): risk += 20
    if features_dict.get("is_shortened"):  risk += 15
    if features_dict.get("brand_in_domain") and not features_dict.get("use_https"):
        risk += 20

    risk = min(risk, 100)

    # ── Result label ──────────────────────────────────────────────────────────
    if risk >= 70:
        result = "DANGEROUS"
    elif risk >= 40:
        result = "SUSPICIOUS"
    else:
        result = "SAFE"

    # ── Flags สำหรับ popup ────────────────────────────────────────────────────
    flags = []
    if features_dict.get("has_ip"):
        flags.append({"icon": "🖥️", "text": "Uses IP instead of domain",   "bad": True})
    if not features_dict.get("use_https"):
        flags.append({"icon": "🔓", "text": "Does not use HTTPS",        "bad": True})
    else:
        flags.append({"icon": "🔒", "text": "Uses HTTPS",           "bad": False})
    if features_dict.get("suspicious_tld"):
        flags.append({"icon": "⚠️", "text": "Suspicious TLD",       "bad": True})
    if features_dict.get("is_shortened"):
        flags.append({"icon": "🔗", "text": "URL Shortener",       "bad": True})
    if features_dict.get("brand_in_domain"):
        flags.append({"icon": "🎭", "text": "Imitates brand",      "bad": True})
    if features_dict.get("suspicious_word"):
        flags.append({"icon": "🚨", "text": "Contains suspicious words",        "bad": True})

    return jsonify({
        "result":       result,
        "risk":         risk,
        "safety_score": 100 - risk,
        "flags":        flags,
        "ml_prediction": int(prediction),
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)