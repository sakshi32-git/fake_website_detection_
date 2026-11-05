import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.services.url_feature_extractor import (
    extract_features,
    feature_dict,
    FEATURE_COLUMNS,
    POPULAR_TLDS,
    SUSPICIOUS_EXTENSIONS
)
from backend.services.phishing_predictor import PhishingPredictor

client = TestClient(app)

def test_feature_columns_count():
    assert len(FEATURE_COLUMNS) == 16
    assert FEATURE_COLUMNS[0] == "url_length"
    assert FEATURE_COLUMNS[1] == "has_ip_address"
    assert FEATURE_COLUMNS[2] == "dot_count"
    assert FEATURE_COLUMNS[3] == "https_flag"
    assert FEATURE_COLUMNS[4] == "url_entropy"
    assert FEATURE_COLUMNS[15] == "percentage_numeric_chars"

def test_extract_features_structure():
    url = "https://www.google.com/search?q=test"
    feats = extract_features(url)
    assert len(feats) == 16
    assert all(isinstance(v, (int, float)) for v in feats)

    fmap = feature_dict(url)
    assert len(fmap) == 16
    assert fmap["https_flag"] == 1
    assert fmap["has_ip_address"] == 0
    assert fmap["query_param_count"] == 1

def test_extract_features_ip_address():
    url = "http://192.168.1.1/admin/login.php"
    fmap = feature_dict(url)
    assert fmap["has_ip_address"] == 1
    assert fmap["https_flag"] == 0
    assert fmap["suspicious_file_extension"] == 1  # .php is in suspicious exts

def test_extract_features_hyphen_and_tld():
    url = "http://secure-paypal-login.xyz/account"
    fmap = feature_dict(url)
    assert fmap["has_hyphen_in_domain"] == 1
    assert fmap["tld_popularity"] == 0  # xyz is not in primary popular set
    assert fmap["tld_length"] == 3

def test_predictor_singleton_and_schema():
    predictor = PhishingPredictor.get_instance()
    assert predictor.model is not None
    assert predictor.model.n_features_in_ == 16

    res = predictor.predict("https://www.google.com")
    assert "url" in res
    assert "label" in res
    assert "is_phishing" in res
    assert "confidence" in res
    assert "phishing_prob" in res
    assert "legit_prob" in res
    assert "risk_level" in res
    assert "features_used" in res
    assert res["label"] in ("Legitimate", "Phishing")
    assert 0.0 <= res["confidence"] <= 1.0

def test_predictor_known_legitimate_urls():
    predictor = PhishingPredictor.get_instance()

    legit_urls = [
        "https://www.google.com",
        "https://www.github.com/login",
        "https://www.amazon.com/dp/B08L5TNJHG",
    ]
    for url in legit_urls:
        res = predictor.predict(url)
        assert res["label"] == "Legitimate", f"Expected {url} to be Legitimate, got {res}"
        assert res["is_phishing"] is False
        assert res["legit_prob"] > 0.5

def test_predictor_known_phishing_urls():
    predictor = PhishingPredictor.get_instance()

    phishing_urls = [
        "http://192.168.1.1/login.php",
        "http://paypal-secure-login.xyz/account/update?token=abc123",
        "http://g00gle-login.com/verify.php",
    ]
    for url in phishing_urls:
        res = predictor.predict(url)
        assert res["label"] == "Phishing", f"Expected {url} to be Phishing, got {res}"
        assert res["is_phishing"] is True
        assert res["phishing_prob"] > 0.5

def test_api_predict_url_endpoint():
    # Valid call
    resp = client.post("/api/predict-url", json={"url": "https://www.google.com"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["label"] == "Legitimate"
    assert data["is_phishing"] is False
    assert "features_used" in data

    # Empty URL validation
    resp_bad = client.post("/api/predict-url", json={"url": "   "})
    assert resp_bad.status_code == 400

def test_api_model_info_endpoint():
    resp = client.get("/api/model-info")
    assert resp.status_code == 200
    info = resp.json()
    assert info["model_type"] == "XGBoost"
    assert info["dataset"] == "LegitPhish"
    assert info["n_features"] == 16
    assert info["label_mapping"]["0"] == "Phishing"
    assert info["label_mapping"]["1"] == "Legitimate"

def test_api_analyze_website_includes_ml_details():
    resp = client.post("/api/analyze-website", json={"mode": "url", "url": "https://www.google.com"})
    assert resp.status_code == 200
    data = resp.json()
    assert "verdict" in data
    assert "Likely Real" in data["verdict"]
    assert "ml_details" in data
    assert data["ml_details"]["label"] == "Legitimate"
    assert "LegitPhish" in data["explanation"]

