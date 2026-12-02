"""Conformal routing against the notebook's fixed thresholds, on the held-out test set.

For each base model (the notebook's TF-IDF + logistic regression, and ModernBERT if it has been
fine-tuned) and each alpha:

* calibrate a Mondrian conformal classifier on the validation split (neither model saw it in training);
* on the test split, report per-class coverage (the guarantee says >= 1 - alpha), the share of
  emails escalated to the deep path, and the error rate among the emails decided automatically.

The notebook's routing (auto-decide outside 0.15..0.85) is scored the same way for comparison.

Run: ``python -m experiments.conformal``. Writes ``experiments/results/conformal.{json,md}``.
"""

from __future__ import annotations

import json

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion

from experiments.data import ROOT, check_split, load_splits, ml_preprocess
from phishsentinel.conformal import ConformalClassifier, RiskControlledRouter, coverage

OUT = ROOT / "experiments" / "results"
ALPHAS = (0.005, 0.01, 0.02, 0.05)


def tfidf_probabilities(splits) -> tuple[np.ndarray, np.ndarray]:
    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=150_000,
                                 sublinear_tf=True)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3,
                                 max_features=200_000, sublinear_tf=True)),
    ])
    x = features.fit_transform(splits["train"].text.map(ml_preprocess))
    clf = LogisticRegression(C=8.0, max_iter=3000, class_weight="balanced").fit(
        x, splits["train"].label)

    def proba(df):
        return clf.predict_proba(features.transform(df.text.map(ml_preprocess)))[:, 1]

    return proba(splits["val"]), proba(splits["test"])


def auto_error(probabilities: np.ndarray, labels: np.ndarray, decide) -> tuple[float, float, int]:
    """Error rate among auto-decided emails, share escalated, and missed phishing on the fast path."""
    decisions = [decide(p) for p in probabilities]
    auto = [(d, y) for d, y in zip(decisions, labels, strict=True) if d != "escalate"]
    wrong = sum((d == "phishing") != bool(y) for d, y in auto)
    missed = sum(d == "legitimate" and y == 1 for d, y in auto)
    return wrong / max(len(auto), 1), 1 - len(auto) / len(labels), int(missed)


def main() -> None:
    splits = load_splits()
    check_split(splits)
    y_val = splits["val"].label.to_numpy()
    y_test = splits["test"].label.to_numpy()

    models = {"TF-IDF + logistic regression": tfidf_probabilities(splits)}
    bert = OUT / "transformer_val_proba.npy"
    if bert.is_file():
        models["ModernBERT-base, fine-tuned"] = (np.load(bert), np.load(OUT / "transformer_test_proba.npy"))

    rows = []
    for name, (p_val, p_test) in models.items():
        def fixed(p):
            return "legitimate" if p <= 0.15 else "phishing" if p >= 0.85 else "escalate"
        err, esc, missed = auto_error(p_test, y_test, fixed)
        rows.append({"model": name, "policy": "fixed band 0.15-0.85 (notebook)", "alpha": None,
                     "coverage_phishing": None, "coverage_legitimate": None,
                     "escalation_rate": esc, "auto_error_rate": err, "missed_phishing_auto": missed})
        for alpha in ALPHAS:
            cp = ConformalClassifier(alpha).fit(p_val, y_val)
            cov = coverage(cp, p_test.tolist(), y_test.tolist())
            err, esc, missed = auto_error(p_test, y_test, cp.decide)
            low, high = cp.thresholds()
            rows.append({"model": name, "policy": f"conformal, alpha={alpha}", "alpha": alpha,
                         **cov, "auto_error_rate": err, "missed_phishing_auto": missed,
                         "band": [round(float(low), 4), round(float(high), 4)]})

        for target in (0.005, 0.01):
            router = RiskControlledRouter(max_miss=target, max_false_alarm=target, delta=0.05)
            router.fit(p_val, y_val)
            err, esc, missed = auto_error(p_test, y_test, router.decide)
            n_phish, n_legit = int(y_test.sum()), int((1 - y_test).sum())
            false_alarms = sum(router.decide(p) == "phishing" and y == 0
                               for p, y in zip(p_test, y_test, strict=True))
            rows.append({"model": name, "policy": f"risk control, miss & false alarm ≤ {target:.1%} (95% conf.)",
                         "alpha": target, "coverage_phishing": 1 - missed / n_phish,
                         "coverage_legitimate": 1 - false_alarms / n_legit,
                         "escalation_rate": esc, "auto_error_rate": err,
                         "missed_phishing_auto": missed,
                         "band": [round(float(router.low), 4), round(float(router.high), 4)]})

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "conformal.json").write_text(json.dumps(rows, indent=2, default=float))
    lines = [
        "# Conformal routing",
        "",
        "Generated by `python -m experiments.conformal`. Calibrated on the validation split "
        f"({len(y_val):,} emails), evaluated on the test split ({len(y_test):,}). Coverage is the "
        "share of each class whose true label is in the prediction set (guaranteed ≥ 1 − α); for the "
        "risk-controlled rows the columns are 1 − (fast-path miss rate) and 1 − (fast-path false-alarm "
        "rate), each guaranteed ≥ 1 − target with 95% confidence over the calibration draw; "
        "escalated emails go to the deep path; the error rate is over the emails decided "
        "automatically.",
        "",
        "| Model | Policy | Phishing not auto-cleared | Legitimate not auto-flagged | Escalated | Error when auto-decided | Phishing missed on fast path | Auto-decide band |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        cov_p = "–" if r["coverage_phishing"] is None else f"{100 * r['coverage_phishing']:.2f}%"
        cov_l = "–" if r["coverage_legitimate"] is None else f"{100 * r['coverage_legitimate']:.2f}%"
        band = "p ≤ 0.15 or ≥ 0.85" if r["alpha"] is None else f"p ≤ {r['band'][0]} or ≥ {r['band'][1]}"
        lines.append(f"| {r['model']} | {r['policy']} | {cov_p} | {cov_l} | "
                     f"{100 * r['escalation_rate']:.1f}% | {100 * r['auto_error_rate']:.2f}% | "
                     f"{r['missed_phishing_auto']} | {band} |")
    (OUT / "conformal.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
