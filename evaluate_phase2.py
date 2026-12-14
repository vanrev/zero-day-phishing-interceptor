import random
import time
from pathlib import Path
from urllib.parse import urlparse
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, roc_curve

from char_cnn_utils import CharCNNOnnxRunner
from extractor import extract_features

DATA_DIR = Path("data/processed")
random.seed(42)


def low_fpr_metrics(y_true: np.ndarray, y_prob: np.ndarray) -> dict:
    fpr, tpr, _ = roc_curve(y_true, y_prob)
    tpr_1 = float(tpr[fpr <= 0.01].max()) if (fpr <= 0.01).any() else 0.0
    tpr_01 = float(tpr[fpr <= 0.001].max()) if (fpr <= 0.001).any() else 0.0
    pauc_1 = float(roc_auc_score(y_true, y_prob, max_fpr=0.01))
    return {"TPR@1%FPR": round(tpr_1, 4), "TPR@0.1%FPR": round(tpr_01, 4), "pAUC@1%FPR": round(pauc_1, 4)}


def attack_homoglyph(u: str) -> str:
    return u.replace("a", "\u0430", 1).replace("o", "\u043e", 1)


def attack_typosquat(u: str) -> str:
    p = urlparse(u if u.startswith(("http://", "https://")) else "http://" + u)
    h = (p.hostname or "example.com").replace("l", "1", 1)
    return f"http://secure-{h}{p.path or '/'}"


def attack_token_padding(u: str) -> str:
    sep = "&" if "?" in u else "?"
    return f"{u}{sep}utm_source=newsletter&article=documentation-guide-2026&page=about"


def attack_single_encode(u: str) -> str:
    for kw in ("login", "verify", "secure", "account", "signin"):
        if kw in u.lower():
            enc = "".join(f"%{ord(c):02x}" for c in kw)
            return u.replace(kw, enc, 1)
    return u + "/%6c%6f%67%69%6e"


def attack_double_encode(u: str) -> str:
    return u + "/%256c%256f%2567%2569%256e"


def attack_subdomain_reorder(u: str) -> str:
    p = urlparse(u if u.startswith(("http://", "https://")) else "http://" + u)
    parts = (p.hostname or "").split(".")
    if len(parts) > 3:
        sub = parts[:-2]
        random.shuffle(sub)
        host = ".".join(sub + parts[-2:])
        return f"http://{host}{p.path or '/'}"
    return u


def main():
    v3 = joblib.load("model_bundle_v3.joblib")
    cb, lgb, ebm, te = v3["catboost"], v3["lightgbm"], v3["ebm"], v3["target_encoder"]
    num_f, cat_f, all_f = v3["numeric_features"], v3["categorical_features"], v3["feature_names"]
    te_cols = [f"{c}_te" for c in cat_f]
    coef, intercept = v3["meta_coef"], v3["meta_intercept"]
    iso_x, iso_y = v3["iso_x"], v3["iso_y"]
    cnn = CharCNNOnnxRunner("char_cnn_int8.onnx")

    def score_urls(urls: list[str]) -> np.ndarray:
        X = pd.DataFrame([extract_features(u) for u in urls])[all_f]
        for c in cat_f:
            X[c] = X[c].astype(str)
        X_num = X[num_f].copy()
        X_num[te_cols] = te.transform(X[cat_f])
        S = np.column_stack([
            cb.predict_proba(X)[:, 1],
            lgb.predict_proba(X_num)[:, 1],
            ebm.predict_proba(X_num)[:, 1],
            cnn.predict_proba(urls),
        ])
        return np.clip(np.interp(S @ coef + intercept, iso_x, iso_y), 0.0, 1.0)

    test_df = pd.read_parquet(DATA_DIR / "test.parquet")
    X_test = pd.read_parquet(DATA_DIR / "feats_test.parquet")[all_f]
    for c in cat_f:
        X_test[c] = X_test[c].astype(str)
    X_test_num = X_test[num_f].copy()
    X_test_num[te_cols] = te.transform(X_test[cat_f])
    S_test = np.column_stack([
        cb.predict_proba(X_test)[:, 1],
        lgb.predict_proba(X_test_num)[:, 1],
        ebm.predict_proba(X_test_num)[:, 1],
        cnn.predict_proba(test_df["url"].tolist()),
    ])
    y_test = test_df["label"].to_numpy()
    p_test = np.clip(np.interp(S_test @ coef + intercept, iso_x, iso_y), 0.0, 1.0)

    print("=== LOW-FPR TAIL METRICS (HELD-OUT TEST) ===")
    print(low_fpr_metrics(y_test, p_test))

    # 1. CANON Counterfactual Prefix-Strip Ablation (target: 0.0% flips)
    sample_500 = test_df["url"].sample(500, random_state=42).tolist()
    stripped = [u.replace("https://www.", "").replace("http://www.", "").replace("https://", "").replace("http://", "") for u in sample_500]
    p_orig = (score_urls(sample_500) >= 0.5).astype(int)
    p_strip = (score_urls(stripped) >= 0.5).astype(int)
    print(f"\nCANON Prefix-Strip Prediction Flip Rate: {(p_orig != p_strip).mean() * 100:.2f}% (target: 0.00%)")

    # 2. 6-Vector Adversarial Evasion Harness on 1,000 detected phishing URLs
    detected_mask = (y_test == 1) & (p_test >= 0.5)
    phish_urls = test_df.loc[detected_mask, "url"].sample(min(1000, int(detected_mask.sum())), random_state=42).tolist()

    attacks = {
        "UTS #39 Homoglyphs": attack_homoglyph,
        "Typosquat + Hyphen": attack_typosquat,
        "Benign Token Padding": attack_token_padding,
        "Single %XX Encoding": attack_single_encode,
        "Double %25 Encoding": attack_double_encode,
        "Subdomain Reordering": attack_subdomain_reorder,
    }
    print(f"\n=== 6-VECTOR ADVERSARIAL EVASION RATE (N={len(phish_urls)} Phishing URLs) ===")
    for name, fn in attacks.items():
        mutated = [fn(u) for u in phish_urls]
        evasion = float((score_urls(mutated) < 0.5).mean()) * 100.0
        print(f"  {name:22s}: {evasion:5.2f}% evasion (lower is better)")

    # 3. Single-URL CPU Latency Profile
    lats = []
    for u in sample_500[:100]:
        ts = time.perf_counter()
        _ = score_urls([u])
        lats.append((time.perf_counter() - ts) * 1000)
    print(f"\nSingle-URL End-to-End CPU Latency: p50={np.percentile(lats, 50):.1f} ms, p95={np.percentile(lats, 95):.1f} ms")


if __name__ == "__main__":
    main()