"""Ablation / drift evaluation: ML-only vs rules-only vs hybrid on a labelled URL list.

Input CSV must have columns: url,label   (label: 1 = phishing, 0 = legitimate)
Example:
    python evaluate.py --urls data/fresh_urls.csv
Prepare data/fresh_urls.csv from PhishTank (phishing) + Tranco/Alexa top sites (legit).
"""
import argparse
from pathlib import Path

import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

from detector import FeatureExtractor, PhishingClassifier, SecurityRuleEngine, HybridScorer
from detector import config


def score_all(urls):
    clf = PhishingClassifier()
    rows = []
    for u in urls:
        fx = FeatureExtractor(u)
        ml = clf.ml_risk(fx.to_dataframe())
        rs, warns, flags = SecurityRuleEngine(fx.normalized_url, fx.parsed).evaluate()
        hybrid = HybridScorer().compute(fx.normalized_url, ml, rs, warns, flags).risk_score
        rows.append({"url": u, "ml": ml, "rules": rs, "hybrid": hybrid})
    return pd.DataFrame(rows)


def report(name, y_true, scores, threshold=config.PHISHING_THRESHOLD):
    y_pred = (scores >= threshold).astype(int)
    return {
        "system": name,
        "accuracy": round(accuracy_score(y_true, y_pred), 4),
        "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
        "false_positives": int(((y_pred == 1) & (y_true == 0)).sum()),
        "false_negatives": int(((y_pred == 0) & (y_true == 1)).sum()),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--urls", required=True, help="CSV with columns url,label")
    ap.add_argument("--out", default="results/ablation.csv")
    args = ap.parse_args()

    df = pd.read_csv(args.urls)
    scores = score_all(df["url"].tolist())
    y = df["label"].astype(int).values

    table = pd.DataFrame([
        report("ML only", y, scores["ml"]),
        report("Rules only", y, scores["rules"]),
        report("Hybrid (0.7/0.3 + overrides)", y, scores["hybrid"]),
    ])
    print(table.to_string(index=False))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    table.to_csv(out, index=False)
    scores.assign(label=y).to_csv(out.with_name("per_url_scores.csv"), index=False)
    print(f"\nSaved → {out} and {out.with_name('per_url_scores.csv')}")


if __name__ == "__main__":
    main()
