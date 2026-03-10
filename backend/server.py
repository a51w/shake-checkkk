from flask import Flask, request, jsonify
from feature_extractor import extract_features

app = Flask(__name__)

@app.route("/check", methods=["POST"])
def check():

    data = request.json
    url = data["url"]

    features = extract_features(url)

    risk = 10

    if features["has_ip"]:
        risk += 40

    if features["has_at"]:
        risk += 40

    if features["long_url"]:
        risk += 20

    if features["many_dots"]:
        risk += 20

    if features["suspicious_word"]:
        risk += 20

    if risk > 100:
        risk = 100

    if risk >= 70:
        result = "DANGEROUS"
    elif risk >= 40:
        result = "SUSPICIOUS"
    else:
        result = "SAFE"

    return jsonify({
        "risk": risk,
        "result": result
    })


if __name__ == "__main__":
    app.run(port=5000)