import time
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    classification_report,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

from char_cnn_utils import CharCNNOnnxRunner

DATA_DIR = Path("data/processed")
ALPHA_BENIGN = 0.01
ALPHA_PHISH = 0.02


def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 15) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for i in range(n_bins):
        mask = (y_prob >= bins[i]) & (y_prob < bins[i + 1] if i < n_bins - 1 else y_prob <= bins[i + 1])
        if mask.any():
            ece += (mask.sum() / len(y_true)) * abs(y_true[mask].mean() - y_prob[mask].mean())
    return float(ece)


def mondrian_quantiles(y_cal: np.ndarray, p: np.ndarray, a0: float, a1: float) -> tuple[float, float]:
    s0 = p[y_cal == 0]
    q0 = float(np.quantile(s0, min(np.ceil((len(s0) + 1) * (1.0 - a0)) / len(s0), 1.0), method="higher"))
    s1 = 1.0 - p[y_cal == 1]
    q1 = float(np.quantile(s1, min(np.ceil((len(s1) + 1) * (1.0 - a1)) / len(s1), 1.0), method="higher"))
    return q0, q1


def mondrian_tier(p: float, q0: float, q1: float) -> str:
    in_0 = p <= q0
    in_1 = (1.0 - p) <= q1
    if in_0 and not in_1:
        return "safe"
    if in_1 and not in_0:
        return "phishing"
    return "suspicious"


def main():
    t0 = time.time()
    v2 = joblib.load("model_bundle_v2.joblib")
    cb_model = v2["catboost"]
    lgb_model = v2["lightgbm"]
    ebm_model = v2["ebm"]
    te = v2["target_encoder"]
    num_feats = v2["numeric_features"]
    cat_feats = v2["categorical_features"]
    all_feats = v2["feature_names"]
    te_cols = [f"{c}_te" for c in cat_feats]

    cnn = CharCNNOnnxRunner("char_cnn_int8.onnx")

    def get_4branch_probs(split: str):
        df = pd.read_parquet(DATA_DIR / f"{split}.parquet")
        X = pd.read_parquet(DATA_DIR / f"feats_{split}.parquet")[all_feats]
        for c in cat_feats:
            X[c] = X[c].astype(str)
        X_num = X[num_feats].copy()
        X_num[te_cols] = te.transform(X[cat_feats])

        p_cb = cb_model.predict_proba(X)[:, 1]
        p_lgb = lgb_model.predict_proba(X_num)[:, 1]
        p_ebm = ebm_model.predict_proba(X_num)[:, 1]
        p_cnn = cnn.predict_proba(df["url"].tolist())
        return np.column_stack([p_cb, p_lgb, p_ebm, p_cnn]), df["label"].to_numpy(), df["etld1"].to_numpy()

    print("Scoring val / cal / test across all 4 branches...", flush=True)
    S_val, y_val, g_val = get_4branch_probs("val")
    S_cal, y_cal, _ = get_4branch_probs("cal")
    S_test, y_test, _ = get_4branch_probs("test")

    # Domain-grouped 50/50 split of val: first half fits 4-branch LR, second half fits Isotonic
    gss = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=42)
    lr_idx, iso_idx = next(gss.split(S_val, y_val, groups=g_val))

    meta_lr = LogisticRegression(C=1.0, max_iter=500)
    meta_lr.fit(S_val[lr_idx], y_val[lr_idx])
    coef = np.asarray(meta_lr.coef_[0], dtype=float)
    intercept = float(meta_lr.intercept_[0])
    print("4-Branch Meta Weights [CB, LGB, EBM, CharCNN]:", np.round(coef, 4), "intercept:", round(intercept, 4))

    iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
    val_logits_iso = S_val[iso_idx] @ coef + intercept
    iso.fit(val_logits_iso, y_val[iso_idx])
    iso_x = np.asarray(iso.X_thresholds_, dtype=float)
    iso_y = np.asarray(iso.y_thresholds_, dtype=float)

    def predict_v3(S: np.ndarray) -> np.ndarray:
        z = S @ coef + intercept
        return np.clip(np.interp(z, iso_x, iso_y), 0.0, 1.0)

    cal_probs = predict_v3(S_cal)
    q0, q1 = mondrian_quantiles(y_cal, cal_probs, ALPHA_BENIGN, ALPHA_PHISH)
    print(f"Phase 2 Mondrian Quantiles: q0={q0:.5f}, q1={q1:.5f}")

    # Evaluate Phase 1 vs Char-CNN alone vs Phase 2 on untouched TEST split
    test_p_v3 = predict_v3(S_test)
    test_p_cnn = S_test[:, 3]

    # Phase 1 calibrated predictions (using exact NumPy logit path)
    cc_v2 = v2["meta_cal"].calibrated_classifiers_[0]
    lr_v2 = getattr(cc_v2.estimator, "estimator", cc_v2.estimator)
    iso_v2 = cc_v2.calibrators[0]
    z_v2 = S_test[:, :3] @ np.asarray(lr_v2.coef_[0]) + float(lr_v2.intercept_[0])
    test_p_v2 = np.clip(np.interp(z_v2, iso_v2.X_thresholds_, iso_v2.y_thresholds_), 0.0, 1.0)

    print("\n=== HELD-OUT DOMAIN-DISJOINT TEST COMPARISON ===")
    for label, probs in [
        ("Phase 1 (Tabular 3-Stack)", test_p_v2),
        ("Char-CNN Standalone", test_p_cnn),
        ("Phase 2 (4-Branch Hybrid)", test_p_v3),
    ]:
        preds = (probs >= 0.5).astype(int)
        print(
            f"{label:26s} | ROC-AUC={roc_auc_score(y_test, probs):.4f} | "
            f"PR-AUC={average_precision_score(y_test, probs):.4f} | "
            f"Acc={accuracy_score(y_test, preds):.4f} | "
            f"Brier={brier_score_loss(y_test, probs):.4f} | "
            f"ECE={compute_ece(y_test, probs):.4f}"
        )

    # McNemar's test (Phase 2 vs Phase 1)
    ok_v2 = ((test_p_v2 >= 0.5).astype(int) == y_test)
    ok_v3 = ((test_p_v3 >= 0.5).astype(int) == y_test)
    b = int((ok_v2 & ~ok_v3).sum())   # v2 right, v3 wrong
    c = int((~ok_v2 & ok_v3).sum())   # v2 wrong, v3 right
    p_mcnemar = binomtest(min(b, c), b + c, 0.5).pvalue if (b + c) > 0 else 1.0
    print(f"\nMcNemar Phase 2 vs Phase 1: v3_wins={c}, v2_wins={b}, p={p_mcnemar:.3e}")

    tiers = pd.Series([mondrian_tier(p, q0, q1) for p in test_p_v3])
    print("\nPhase 2 Classification Report:")
    print(classification_report(y_test, (test_p_v3 >= 0.5).astype(int), target_names=["legitimate", "phishing"]))
    print("Phase 2 Mondrian 3-Tier Distribution:\n", tiers.value_counts(normalize=True).round(4))
    benign_ab = ((tiers == "phishing") & (y_test == 0)).sum() / (y_test == 0).sum()
    phish_ap = ((tiers == "safe") & (y_test == 1)).sum() / (y_test == 1).sum()
    print(f"Empirical Benign Auto-Block: {benign_ab:.4f} (target <= {ALPHA_BENIGN})")
    print(f"Empirical Phish Auto-Pass:   {phish_ap:.4f} (target <= {ALPHA_PHISH})")

    bundle_v3 = {
        "catboost": cb_model,
        "lightgbm": lgb_model,
        "ebm": ebm_model,
        "target_encoder": te,
        "meta_coef": coef,
        "meta_intercept": intercept,
        "iso_x": iso_x,
        "iso_y": iso_y,
        "numeric_features": num_feats,
        "categorical_features": cat_feats,
        "feature_names": all_feats,
        "q0": q0,
        "q1": q1,
        "alpha_benign": ALPHA_BENIGN,
        "alpha_phish": ALPHA_PHISH,
        "version": "3.0",
    }
    joblib.dump(bundle_v3, "model_bundle_v3.joblib", compress=3)
    print(f"\nSaved model_bundle_v3.joblib in {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()