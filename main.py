import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from extractor import extract_features, is_trusted_top5k, locate_suspicious_spans

app = FastAPI(title="Zero-Day Phishing Interceptor API v2")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)

bundle = joblib.load("model_bundle_v2.joblib")
cb_model = bundle["catboost"]
lgb_model = bundle["lightgbm"]
ebm_model = bundle["ebm"]
te = bundle["target_encoder"]
meta_cal = bundle["meta_cal"]
NUM_FEATS = bundle["numeric_features"]
CAT_FEATS = bundle["categorical_features"]
ALL_FEATS = bundle["feature_names"]
TE_COLS = [f"{c}_te" for c in CAT_FEATS]
Q0, Q1 = bundle["q0"], bundle["q1"]

REASON_TRANSLATIONS = {
    "has_punycode_label": "Uses Punycode (xn--) encoding often abused in lookalike domain spoofing",
    "uts39_mixed_script_level": "Mixes characters from different alphabets to mimic a trusted site",
    "confusable_char_count": "Contains visually deceptive homoglyph characters",
    "brand_in_subdomain_not_etld": "Places a well-known brand name in a subdomain to disguise the real host",
    "max_brand_jw_sim_etld": "Domain name closely resembles a frequently impersonated brand (typosquatting)",
    "is_free_hosting_subdomain": "Hosted on a free cloud-subdomain platform commonly abused for phishing",
    "tld_te": "Uses a top-level domain (TLD) with elevated phishing abuse rates",
    "public_suffix_te": "Uses a public suffix frequently associated with phishing campaigns",
    "double_encoded_flag": "Uses double percent-encoding (%25) to conceal suspicious URL text",
    "percent_encoded_chars": "Contains heavy percent-encoding obfuscating the web address",
    "invisible_unicode_flag": "Contains hidden zero-width or directional Unicode characters",
    "has_ip_address": "Uses a raw IP address instead of a registered domain name",
    "is_shortened": "Uses a URL shortening service that hides the true destination",
    "has_suspicious_keyword": "Contains credential-harvesting keywords (e.g., login, verify, banking)",
    "subdomain_has_suspicious_token": "Embeds sensitive account keywords inside the subdomain structure",
    "count_at": "Contains an '@' symbol that obscures the real destination server",
    "entropy_url": "Exhibits unusually high character randomness typical of generated phishing links",
    "in_tranco_1m": "Domain does not appear in the Tranco Top-1M established site ranking",
    "url_length": "Unusually long URL structure commonly used to hide malicious paths",
}

# Prevent zero/inactive features from appearing as explanations
MIN_EXPLAIN = {
    "has_punycode_label": 1, "uts39_mixed_script_level": 1, "confusable_char_count": 1,
    "brand_in_subdomain_not_etld": 1, "max_brand_jw_sim_etld": 0.80, "is_free_hosting_subdomain": 1,
    "double_encoded_flag": 1, "percent_encoded_chars": 2, "invisible_unicode_flag": 1,
    "has_ip_address": 1, "is_shortened": 1, "has_suspicious_keyword": 1,
    "subdomain_has_suspicious_token": 1, "count_at": 1, "entropy_url": 4.2, "url_length": 55,
}


class URLRequest(BaseModel):
    url: str


@app.get("/health")
def health():
    return {"status": "ok", "version": "2.0", "q0": Q0, "q1": Q1}


@app.post("/predict")
def predict_url(req: URLRequest):
    if is_trusted_top5k(req.url):
        return {
            "url": req.url,
            "verdict": "safe",
            "probability": 0.01,
            "calibrated_prob": 0.01,
            "conformal_set": [0],
            "reasons": [],
            "top_reasons": [],
            "deterministic_spans": [],
        }

    feats = extract_features(req.url)
    X_df = pd.DataFrame([feats])[ALL_FEATS]
    for c in CAT_FEATS:
        X_df[c] = X_df[c].astype(str)

    X_num = X_df[NUM_FEATS].copy()
    X_num[TE_COLS] = te.transform(X_df[CAT_FEATS])

    stack_in = np.column_stack([
        cb_model.predict_proba(X_df)[:, 1],
        lgb_model.predict_proba(X_num)[:, 1],
        ebm_model.predict_proba(X_num)[:, 1],
    ])
    prob = float(meta_cal.predict_proba(stack_in)[0, 1])

    # Mondrian 3-tier conformal gate
    in_0 = prob <= Q0
    in_1 = (1.0 - prob) <= Q1
    cset = [y for y, keep in ((0, in_0), (1, in_1)) if keep]
    if cset == [0]:
        verdict = "safe"
    elif cset == [1]:
        verdict = "phishing"
    else:
        verdict = "suspicious"

    # Native glass-box EBM exact additive attributions (0 ms SHAP overhead)
    term_scores = ebm_model.eval_terms(X_num)[0]
    contributions = []
    for name, val in zip(ebm_model.term_names_, term_scores):
        if " & " in name:  # skip raw 2D interaction labels in user-facing bullet list
            continue
        if val <= 0:
            continue
        raw_val = feats.get(name, 1)
        if name == "in_tranco_1m" and raw_val == 1:
            continue
        if name in MIN_EXPLAIN and raw_val < MIN_EXPLAIN[name]:
            continue
        contributions.append((name, float(val)))

    contributions.sort(key=lambda x: x[1], reverse=True)
    top_reasons = [
        {"feature": f, "impact": round(v, 3), "text": REASON_TRANSLATIONS.get(f, f)}
        for f, v in contributions[:3]
    ]
    plain_reasons = [r["text"] for r in top_reasons]
    spans = locate_suspicious_spans(req.url) if verdict != "safe" else []

    return {
        "url": req.url,
        "verdict": verdict,               # "safe" | "suspicious" | "phishing"
        "probability": round(prob, 4),    # backward-compatible key
        "calibrated_prob": round(prob, 4),
        "conformal_set": cset,
        "reasons": plain_reasons,         # backward-compatible key
        "top_reasons": top_reasons,
        "deterministic_spans": spans,
    }