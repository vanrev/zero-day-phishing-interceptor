import time
from urllib.parse import urlparse
import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from char_cnn_utils import CharCNNOnnxRunner
from extractor import (
    OFFLINE_TLD,
    _TOP_BRANDS,
    _load_assets,
    extract_features,
    is_trusted_top5k,
    locate_suspicious_spans,
)

app = FastAPI(title="Zero-Day Phishing Interceptor API v3 (Hybrid Dual-Branch)")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)

bundle = joblib.load("model_bundle_v3.joblib")
cb_model = bundle["catboost"]
lgb_model = bundle["lightgbm"]
ebm_model = bundle["ebm"]
te = bundle["target_encoder"]
META_COEF = np.asarray(bundle["meta_coef"], dtype=float)
META_INTERCEPT = float(bundle["meta_intercept"])
ISO_X = np.asarray(bundle["iso_x"], dtype=float)
ISO_Y = np.asarray(bundle["iso_y"], dtype=float)
NUM_FEATS = bundle["numeric_features"]
CAT_FEATS = bundle["categorical_features"]
ALL_FEATS = bundle["feature_names"]
TE_COLS = [f"{c}_te" for c in CAT_FEATS]
Q0, Q1 = float(bundle["q0"]), float(bundle["q1"])

cnn_runner = CharCNNOnnxRunner("char_cnn_int8.onnx")

REASON_TRANSLATIONS = {
    "has_punycode_label": "Uses Punycode (xn--) encoding often abused in lookalike domain spoofing",
    "uts39_mixed_script_level": "Mixes characters from different alphabets to mimic a trusted site",
    "confusable_char_count": "Contains visually deceptive homoglyph characters",
    "skeleton_diff_ratio": "Hostname contains lookalike characters differing from standard Latin text",
    "brand_in_subdomain_not_etld": "Places a well-known brand name in a subdomain to disguise the real host",
    "max_brand_jw_sim_etld": "Domain name closely resembles a frequently impersonated brand (typosquatting)",
    "etld_is_exact_brand_match": "Domain structure mismatches expected official brand routing",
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
    "entropy_url": "Exhibits unusually high URL character randomness typical of generated links",
    "entropy_host": "Hostname shows irregular character randomness typical of throwaway domains",
    "in_tranco_1m": "Domain does not appear in the Tranco Top-1M established site ranking",
    "in_tranco_100k": "Domain is outside the Tranco Top-100K high-trust websites",
    "url_length": "Unusually long URL structure commonly used to hide malicious paths",
    "hostname_length": "Abnormal hostname length often used in spoofed domains",
    "path_length": "Unusually long path structure frequently used by phishing kits",
    "count_dots": "Excessive dots in the URL used to mimic multi-level trusted domains",
    "count_hyphens": "Suspicious hyphen pattern commonly seen in spoofed brand domains",
    "count_qm": "Unusual query string structure often used for credential redirection",
    "count_and": "Multiple chained URL query parameters commonly used in phishing redirects",
    "count_eq": "Suspicious key-value query parameters in the web address",
    "count_underscore": "Unusual underscore pattern in the URL path or parameters",
    "count_slash": "Deeply nested URL directory path typical of credential-harvesting kits",
    "count_digits": "High number of digits typical of auto-generated phishing URLs",
    "digit_ratio_url": "High proportion of digits in the URL typical of auto-generated links",
    "digit_ratio_host": "High proportion of digits in the hostname typical of throwaway domains",
    "count_subdomains": "Excessive subdomain nesting used to obscure the true registered domain",
    "path_token_entropy_std": "High randomness variation across URL path segments",
    "avg_to_max_token_len_ratio": "Irregular URL segment lengths indicative of obfuscated or padded paths",
}

MIN_EXPLAIN = {
    "has_punycode_label": 1, "uts39_mixed_script_level": 1, "confusable_char_count": 1,
    "brand_in_subdomain_not_etld": 1, "max_brand_jw_sim_etld": 0.80, "is_free_hosting_subdomain": 1,
    "double_encoded_flag": 1, "percent_encoded_chars": 2, "invisible_unicode_flag": 1,
    "has_ip_address": 1, "is_shortened": 1, "has_suspicious_keyword": 1,
    "subdomain_has_suspicious_token": 1, "count_at": 1, "entropy_url": 4.2,
    "entropy_host": 3.5, "url_length": 55, "hostname_length": 24, "path_length": 25,
    "count_slash": 4, "count_dots": 3, "count_hyphens": 2, "count_subdomains": 2,
    "digit_ratio_url": 0.15, "digit_ratio_host": 0.20,
}


def build_counterfactual(url: str, feats: dict) -> str:
    """Actionable counterfactual cue telling the user what a legitimate destination looks like."""
    _load_assets()
    target = url if url.lower().startswith(("http://", "https://")) else "http://" + url
    try:
        host = (urlparse(target).hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    ext = OFFLINE_TLD(host)
    etld1 = ext.top_domain_under_public_suffix or host

    if feats.get("has_ip_address"):
        return f"This link connects directly to raw IP '{host}'. Legitimate services sign users in on registered domain names over HTTPS, never bare IP addresses."

    lower_url = url.lower()
    for b in _TOP_BRANDS:
        if b in lower_url and b != (ext.domain or "").lower():
            return f"This URL references '{b}', but the real destination domain is '{etld1}'. Official {b.capitalize()} pages end strictly in '{b}.com' (or verified regional domains)."

    if feats.get("has_punycode_label") or feats.get("confusable_char_count", 0) > 0:
        return f"The address '{etld1}' uses internationalized lookalike characters. Navigate manually by typing the official ASCII domain name into your address bar."

    if feats.get("is_free_hosting_subdomain"):
        return f"This page is hosted on a free public subdomain ('{etld1}'). Verify that the organization officially hosts login pages here before entering credentials."

    if feats.get("in_tranco_1m") == 0:
        return f"The registered domain '{etld1}' is unranked in the Tranco Top-1M. Only enter passwords if you independently recognize and trust '{etld1}'."

    return f"Verify that '{etld1}' is the exact organization you intend to interact with before entering sensitive credentials."


def merge_spans(det_spans: list[dict], neural_spans: list[dict]) -> list[dict]:
    """Keep deterministic high-priority spans first; append non-overlapping neural CAM spans."""
    merged = list(det_spans)
    for ns in neural_spans:
        overlaps = any(not (ns["end"] <= ds["start"] or ns["start"] >= ds["end"]) for ds in merged)
        if not overlaps:
            merged.append(ns)
    return merged[:6]


class URLRequest(BaseModel):
    url: str


@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": "3.0",
        "architecture": "CatBoost+LGBM+EBM+CharCNN-ONNX",
        "q0": Q0,
        "q1": Q1,
    }


@app.post("/predict")
def predict_url(req: URLRequest):
    t0 = time.perf_counter()

    if is_trusted_top5k(req.url):
        return {
            "url": req.url,
            "verdict": "safe",
            "probability": 0.01,
            "calibrated_prob": 0.01,
            "char_cnn_prob": 0.01,
            "conformal_set": [0],
            "reasons": [],
            "top_reasons": [],
            "deterministic_spans": [],
            "counterfactual": "",
            "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
        }

    feats = extract_features(req.url)
    X_df = pd.DataFrame([feats])[ALL_FEATS]
    for c in CAT_FEATS:
        X_df[c] = X_df[c].astype(str)

    X_num = X_df[NUM_FEATS].copy()
    X_num[TE_COLS] = te.transform(X_df[CAT_FEATS])

    p_cb = float(cb_model.predict_proba(X_df)[0, 1])
    p_lgb = float(lgb_model.predict_proba(X_num)[0, 1])
    p_ebm = float(ebm_model.predict_proba(X_num)[0, 1])
    p_cnn, neural_spans = cnn_runner.predict_one_with_spans(req.url)

    raw_logit = float(np.dot([p_cb, p_lgb, p_ebm, p_cnn], META_COEF) + META_INTERCEPT)
    prob = float(np.clip(np.interp(raw_logit, ISO_X, ISO_Y), 0.0, 1.0))

    in_0 = prob <= Q0
    in_1 = (1.0 - prob) <= Q1
    cset = [y for y, keep in ((0, in_0), (1, in_1)) if keep]
    verdict = "safe" if cset == [0] else "phishing" if cset == [1] else "suspicious"

    term_scores = ebm_model.eval_terms(X_num)[0]
    contributions = []
    for name, val in zip(ebm_model.term_names_, term_scores):
        if " & " in name or val <= 0:
            continue
        raw_val = feats.get(name, 1)
        if name in ("in_tranco_1m", "in_tranco_100k") and raw_val == 1:
            continue
        if name in MIN_EXPLAIN and raw_val < MIN_EXPLAIN[name]:
            continue
        contributions.append((name, float(val)))

    contributions.sort(key=lambda x: x[1], reverse=True)
    max_imp = contributions[0][1] if contributions else 1.0
    top_reasons = [
        {
            "feature": f,
            "impact": round(v, 3),
            "bar_pct": int(min(100, max(12, round((v / max(max_imp, 1e-6)) * 100)))),
            "text": REASON_TRANSLATIONS.get(f, f),
        }
        for f, v in contributions[:3]
    ]

    if p_cnn >= 0.75 and len(top_reasons) < 3:
        top_reasons.append({
            "feature": "char_cnn_sequence",
            "impact": round(p_cnn, 3),
            "bar_pct": int(round(p_cnn * 100)),
            "text": f"Neural character-sequence model flagged suspicious URL morphology ({int(round(p_cnn * 100))}%)",
        })

    plain_reasons = [r["text"] for r in top_reasons]
    spans = merge_spans(locate_suspicious_spans(req.url), neural_spans) if verdict != "safe" else []
    counterfactual = build_counterfactual(req.url, feats) if verdict != "safe" else ""

    return {
        "url": req.url,
        "verdict": verdict,
        "probability": round(prob, 4),
        "calibrated_prob": round(prob, 4),
        "char_cnn_prob": round(p_cnn, 4),
        "conformal_set": cset,
        "reasons": plain_reasons,
        "top_reasons": top_reasons,
        "deterministic_spans": spans,
        "counterfactual": counterfactual,
        "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
    }