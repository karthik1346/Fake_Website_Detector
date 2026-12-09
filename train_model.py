"""Train the phishing classifier and persist it as models/fake_website_model.pkl.

Usage:
    python train_model.py --data data/Training_Dataset.arff
    python train_model.py --data data/phishing.csv --model rf

Dataset: UCI Phishing Websites (Mohammad, McCluskey, Thabtah 2015).
    https://archive.ics.uci.edu/dataset/327/phishing+websites
Label column 'Result': -1 = phishing, 1 = legitimate.
We map it to: 0 = phishing, 1 = legitimate (class 0 probability = ML risk).
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix, classification_report)
from sklearn.model_selection import train_test_split, cross_val_score

from detector import config

LABEL_COL = "Result"


def load_dataset(path: Path) -> pd.DataFrame:
    if path.suffix.lower() == ".arff":
        from scipy.io import arff
        raw, _ = arff.loadarff(path)
        df = pd.DataFrame(raw)
        # arff loads nominal values as bytes
        for col in df.columns:
            if df[col].dtype == object:
                df[col] = df[col].str.decode("utf-8")
        return df.apply(pd.to_numeric)
    return pd.read_csv(path)


def build_model(name: str):
    if name == "rf":
        return RandomForestClassifier(n_estimators=150, max_depth=12, min_samples_leaf=2,
                                      random_state=42, n_jobs=-1, class_weight="balanced")
    if name == "gb":
        return GradientBoostingClassifier(n_estimators=300, learning_rate=0.05,
                                          max_depth=3, random_state=42)
    if name == "lr":
        return LogisticRegression(max_iter=1000, class_weight="balanced")
    raise ValueError(f"unknown model '{name}'")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="path to .arff or .csv dataset")
    ap.add_argument("--model", default="rf", choices=["rf", "gb", "lr"])
    ap.add_argument("--out", default=str(config.MODEL_PATH))
    ap.add_argument("--test-size", type=float, default=0.2)
    args = ap.parse_args()

    df = load_dataset(Path(args.data))
    missing = [c for c in config.FEATURE_COLUMNS + [LABEL_COL] if c not in df.columns]
    if missing:
        raise SystemExit(f"Dataset is missing columns: {missing}\nFound: {list(df.columns)}")

    X = df[config.FEATURE_COLUMNS].astype(int)
    y = (df[LABEL_COL].astype(int) == 1).astype(int)   # 1 = legit, 0 = phishing
    print(f"Loaded {len(df)} rows — phishing: {(y == 0).sum()}, legitimate: {(y == 1).sum()}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y)

    model = build_model(args.model)
    cv = cross_val_score(model, X_train, y_train, cv=5, scoring="accuracy")
    print(f"5-fold CV accuracy: {cv.mean():.4f} ± {cv.std():.4f}")

    model.fit(X_train, y_train)
    pred = model.predict(X_test)

    metrics = {
        "model": args.model,
        "n_train": int(len(X_train)), "n_test": int(len(X_test)),
        "accuracy": round(accuracy_score(y_test, pred), 4),
        "precision_phishing": round(precision_score(y_test, pred, pos_label=0), 4),
        "recall_phishing": round(recall_score(y_test, pred, pos_label=0), 4),
        "f1_phishing": round(f1_score(y_test, pred, pos_label=0), 4),
        "cv_accuracy_mean": round(float(cv.mean()), 4),
        "confusion_matrix": confusion_matrix(y_test, pred).tolist(),
    }
    print("\n" + classification_report(y_test, pred, target_names=["phishing", "legitimate"]))
    print("Confusion matrix [[TN FP],[FN TP]] with phishing=0:", metrics["confusion_matrix"])

    if hasattr(model, "feature_importances_"):
        imp = sorted(zip(config.FEATURE_COLUMNS, model.feature_importances_),
                     key=lambda t: -t[1])
        print("\nFeature importance:")
        for name, v in imp:
            print(f"  {name:<26} {v:.4f}")
        metrics["feature_importance"] = {k: round(float(v), 4) for k, v in imp}

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out)
    (out.parent / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(f"\nSaved model  → {out}")
    print(f"Saved metrics → {out.parent / 'metrics.json'}")


if __name__ == "__main__":
    main()
