import time
import joblib
import pandas as pd
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from extractor import extract_features

app = FastAPI(title="Zero-Day Phishing Interceptor API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# Load ML Bundle
bundle = joblib.load("model_bundle.joblib")
model, explainer, feature_names = bundle["model"], bundle["explainer"], bundle["features"]

# Plain-language translations for all 20 lexical features
SHAP_TRANSLATIONS = {
    "url_length": "Abnormally long URL string",
    "hostname_length": "Unusually long domain/hostname length",
    "path_length": "Excessively long URL directory path",
    "count_dots": "High number of dots in the URL (domain spoofing pattern)",
    "count_hyphens": "Excessive hyphens (often used to impersonate brand names)",
    "count_at": "Contains '@' symbol used to obscure the true destination",
    "count_qm": "Contains multiple query parameter separators ('?')",
    "count_and": "Complex multi-parameter query chain ('&')",
    "count_eq": "Suspicious key-value parameter structure ('=')",
    "count_underscore": "Unusual use of underscores in the web address",
    "count_slash": "Deep nested directory structure ('/')",
    "count_digits": "High count of numeric characters in the link",
    "digit_ratio_url": "Suspiciously high ratio of numbers in the URL",
    "digit_ratio_host": "High concentration of numbers inside the hostname",
    "count_subdomains": "Excessive subdomain depth (e.g., login.bank.fake.com)",
    "has_ip_address": "Uses a raw IP address instead of a registered domain name",
    "has_suspicious_keyword": "Contains high-risk credential keywords (e.g., login, verify, secure)",
    "entropy_url": "High character randomness across the URL (machine-generated pattern)",
    "entropy_host": "Randomized domain name structure (DGA indicator)",
    "is_shortened": "Uses a URL shortening service that masks the final destination"
}

class URLRequest(BaseModel):
    url: str

@app.post("/predict")
def predict_url(req: URLRequest):
    start_time = time.perf_counter()

    # 1. Extract lexical features
    features = extract_features(req.url)
    df_features = pd.DataFrame([features])[feature_names]

    # 2. Predict probability
    prob = float(model.predict_proba(df_features)[0][1])
    verdict = "phishing" if prob > 0.50 else "legitimate"

    # 3. Compute SHAP feature attributions
    shap_vals = explainer.shap_values(df_features)
    instance_shap = shap_vals[0] if len(shap_vals.shape) == 2 else shap_vals

    contributions = [(feat, val) for feat, val in zip(feature_names, instance_shap) if val > 0]
    contributions.sort(key=lambda x: x[1], reverse=True)

    reasons = [SHAP_TRANSLATIONS.get(feat, feat) for feat, _ in contributions[:3]]
    if not reasons and verdict == "phishing":
        reasons = ["Anomalous lexical URL structure detected"]

    latency_ms = round((time.perf_counter() - start_time) * 1000, 2)

    return {
        "url": req.url,
        "probability": round(prob, 3),
        "verdict": verdict,
        "reasons": reasons,
        "latency_ms": latency_ms
    }