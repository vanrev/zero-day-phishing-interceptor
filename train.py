import os
import joblib
import pandas as pd
import shap
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier
from extractor import FEATURE_NAMES, extract_features


def load_and_clean_csv(filepath: str) -> pd.DataFrame:
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Could not find {filepath} in {os.getcwd()}")

    df = pd.read_csv(filepath)
    df.columns = [c.strip().lower() for c in df.columns]

    for alt in ["status", "class", "type", "target"]:
        if alt in df.columns and "label" not in df.columns:
            df = df.rename(columns={alt: "label"})

    if "url" not in df.columns or "label" not in df.columns:
        raise KeyError(f"Found columns {list(df.columns)}, expected 'url' and 'label'")

    df = df[["url", "label"]].dropna().drop_duplicates(subset=["url"])

    # Normalize all label formats ('bad'/'good', 'phishing'/'legitimate', '1'/'0') to 1 and 0
    label_map = {
        "bad": 1, "phishing": 1, "malicious": 1, "1": 1, "1.0": 1,
        "good": 0, "legitimate": 0, "benign": 0, "0": 0, "0.0": 0
    }
    df["label"] = df["label"].astype(str).str.strip().str.lower().map(label_map)
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)
    return df


def train_model():
    print("Loading and cleaning phishing_urls.csv...")
    df = load_and_clean_csv("phishing_urls.csv")
    print(f"Total unique clean URLs: {len(df)}")

    # Sample 50,000 balanced URLs (25k phishing, 25k legitimate) for fast training
    if len(df) > 50000:
        min_count = min(df["label"].value_counts().min(), 25000)
        df = df.groupby("label", group_keys=False).sample(n=min_count, random_state=42)
        print(f"Sampled {len(df)} balanced URLs ({min_count} per class) for training.")

    print("Extracting lexical features...")
    X_data = pd.DataFrame([extract_features(u) for u in df["url"]])[FEATURE_NAMES]
    y_data = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X_data, y_data, test_size=0.2, random_state=42, stratify=y_data
    )

    print("Training XGBoost Classifier...")
    model = XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        random_state=42,
        eval_metric="logloss"
    )
    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    print(f"\nAccuracy: {accuracy_score(y_test, preds) * 100:.2f}%")
    print(classification_report(y_test, preds))

    print("Generating SHAP TreeExplainer...")
    explainer = shap.TreeExplainer(model)

    joblib.dump(
        {"model": model, "explainer": explainer, "features": FEATURE_NAMES},
        "model_bundle.joblib"
    )
    print("Exported model_bundle.joblib successfully.")


if __name__ == "__main__":
    train_model()