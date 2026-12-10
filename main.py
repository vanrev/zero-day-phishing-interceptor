import time
from urllib.parse import urlparse
import joblib
import pandas as pd
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from extractor import extract_features

app = FastAPI(title="Zero-Day Phishing Interceptor API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

bundle = joblib.load("model_bundle.joblib")
model, explainer, feature_names = bundle["model"], bundle["explainer"], bundle["features"]

# Strict root-domain allowlist (subdomains like www.google.com match; google.com.evil.xyz will NOT)
TRUSTED_DOMAINS = {
    "google.com", "google.co.in", "youtube.com", "youtu.be", "gmail.com",
    "microsoft.com", "live.com", "office.com", "bing.com", "msn.com",
    "github.com", "github.io", "gitlab.com", "stackoverflow.com",
    "wikipedia.org", "wikimedia.org", "reddit.com", "linkedin.com",
    "amazon.com", "amazon.in", "flipkart.com", "apple.com", "netflix.com",
    "instagram.com", "facebook.com", "whatsapp.com", "x.com", "twitter.com",
    "openai.com", "chatgpt.com", "claude.ai", "gemini.google.com",
    "render.com", "vercel.app", "cloudflare.com", "mozilla.org"
}

BLOCK_THRESHOLD = 0.75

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

# Minimum feature value required before displaying its warning text
MIN_EXPLAIN_VALUE = {
    "url_length": 50,
    "hostname_length": 25,
    "path_length": 20,
    "count_dots": 3,
    "count_hyphens": 2,
    "count_at": 1,
    "count_qm": 1,
    "count_and": 2,
    "count_eq": 2,
    "count_underscore": 1,
    "count_slash": 4,
    "count_digits": 5,
    "digit_ratio_url": 0.10,
    "digit_ratio_host": 0.10,
    "count_subdomains": 2,
    "has_ip_address": 1,
    "has_suspicious_keyword": 1,
    "entropy_url": 4.2,
    "entropy_host": 3.5,
    "is_shortened": 1
}

class URLRequest(BaseModel):
    url: str

def is_trusted_domain(url: str) -> bool:
    target = url if url.startswith(("http://", "https://")) else "http://" + url
    try:
        host = (urlparse(target).netloc or "").split(":")[0].lower().rstrip(".")
    except ValueError:
        return False
    return any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS)

@app.post("/predict")
def predict_url(req: URLRequest):
    start_time = time.perf_counter()

    if is_trusted_domain(req.url):
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return {
            "url": req.url,
            "probability": 0.01,
            "verdict": "legitimate",
            "reasons": ["Verified trusted root domain"],
            "latency_ms": latency_ms
        }

    features = extract_features(req.url)
    df_features = pd.DataFrame([features])[feature_names]

    prob = float(model.predict_proba(df_features)[0][1])
    verdict = "phishing" if prob >= BLOCK_THRESHOLD else "legitimate"

    shap_vals = explainer.shap_values(df_features)
    instance_shap = shap_vals[0] if len(shap_vals.shape) == 2 else shap_vals

    contributions = [
        (feat, val)
        for feat, val in zip(feature_names, instance_shap)
        if val > 0 and features.get(feat, 0) >= MIN_EXPLAIN_VALUE.get(feat, 0)
    ]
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