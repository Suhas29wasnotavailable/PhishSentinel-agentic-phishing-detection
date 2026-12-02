"""Fine-tune ModernBERT on the same split as the TF-IDF model, and measure what it buys.

ModernBERT (Warner et al., December 2024) is a modernised BERT encoder: rotary position embeddings,
alternating local/global attention, GeGLU, trained on 2T tokens including code and web text. It is
the current strong default for classification fine-tuning, which makes it the honest challenger for
the notebook's TF-IDF + logistic regression model.

Reported on the held-out test split:

* F1, precision, recall, ROC-AUC and false positives at threshold 0.5;
* detection rate on every test phishing email under the notebook's evasion attacks, with and
  without PhishSentinel's Unicode normalisation in front of the model -- subword tokenisers are a
  different attack surface from character n-grams, and that is worth measuring rather than assuming;
* inference latency per email on this machine.

Run: ``python -m experiments.finetune_transformer``. Writes ``experiments/results/transformer.json``
and the test-set probabilities (for the conformal experiment) to ``experiments/results/``.
"""

from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

from experiments.attacks import ATTACKS
from experiments.data import ROOT, check_split, load_splits
from phishsentinel.text import normalize

MODEL = os.environ.get("PHISH_TRANSFORMER", "answerdotai/ModernBERT-base")
MAX_LEN = 256
BATCH = 16
EPOCHS = 2
LR = 3e-5
SEED = 42
OUT = ROOT / "experiments" / "results"
CKPT = ROOT / "models" / "modernbert-phish"


def device() -> torch.device:
    return torch.device("mps" if torch.backends.mps.is_available() else "cpu")


@torch.no_grad()
def predict(model, tok, texts: list[str], dev: torch.device, batch: int = 64) -> np.ndarray:
    model.eval()
    out = []
    for i in range(0, len(texts), batch):
        enc = tok(texts[i:i + batch], truncation=True, max_length=MAX_LEN, padding=True,
                  return_tensors="pt").to(dev)
        logits = model(**enc).logits.float()
        out.append(torch.softmax(logits, -1)[:, 1].cpu().numpy())
    return np.concatenate(out)


def main() -> None:
    torch.manual_seed(SEED)
    np.random.seed(SEED)
    splits = load_splits()
    check_split(splits)
    dev = device()
    tok = AutoTokenizer.from_pretrained(MODEL)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL, num_labels=2).to(dev)

    train = splits["train"]
    texts = [normalize(t) for t in train.text]
    labels = torch.tensor(train.label.to_numpy())
    steps = EPOCHS * math.ceil(len(texts) / BATCH)
    optim = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=0.01)
    sched = get_linear_schedule_with_warmup(optim, int(0.06 * steps), steps)

    started = time.time()
    step = 0
    for epoch in range(EPOCHS):
        model.train()
        order = np.random.permutation(len(texts))
        for i in range(0, len(order), BATCH):
            idx = order[i:i + BATCH]
            enc = tok([texts[j] for j in idx], truncation=True, max_length=MAX_LEN, padding=True,
                      return_tensors="pt").to(dev)
            loss = model(**enc, labels=labels[idx].to(dev)).loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optim.step()
            sched.step()
            optim.zero_grad()
            step += 1
            if step % 100 == 0:
                print(f"epoch {epoch + 1} step {step}/{steps} loss {loss.item():.4f} "
                      f"{time.time() - started:.0f}s", flush=True)
        val = splits["val"]
        p_val = predict(model, tok, [normalize(t) for t in val.text], dev)
        print(f"epoch {epoch + 1}: val F1 {f1_score(val.label, p_val >= 0.5):.4f} "
              f"AUC {roc_auc_score(val.label, p_val):.4f}", flush=True)

    CKPT.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(CKPT)
    tok.save_pretrained(CKPT)

    test = splits["test"]
    y = test.label.to_numpy()
    t0 = time.time()
    p = predict(model, tok, [normalize(t) for t in test.text], dev)
    latency_ms = 1000 * (time.time() - t0) / len(test)
    p_val = predict(model, tok, [normalize(t) for t in splits["val"].text], dev)

    phish = test[test.label == 1].text.tolist()
    robustness = {}
    for name, attack in ATTACKS.items():
        adv = [attack(t, i) for i, t in enumerate(phish)]
        raw = predict(model, tok, adv, dev)
        defended = predict(model, tok, [normalize(t) for t in adv], dev)
        robustness[name] = {"no_defence": float((raw >= 0.5).mean()),
                            "normalised": float((defended >= 0.5).mean())}
        print(name, robustness[name], flush=True)

    pred = p >= 0.5
    result = {
        "model": MODEL, "max_len": MAX_LEN, "epochs": EPOCHS, "lr": LR, "batch": BATCH,
        "device": str(dev), "train_seconds": round(time.time() - started),
        "test": {"f1": f1_score(y, pred), "precision": precision_score(y, pred),
                 "recall": recall_score(y, pred), "roc_auc": roc_auc_score(y, p),
                 "false_positives": int(((pred == 1) & (y == 0)).sum()),
                 "false_negatives": int(((pred == 0) & (y == 1)).sum()), "n": int(len(y))},
        "latency_ms_per_email": latency_ms,
        "robustness_detection_rate": robustness,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "transformer.json").write_text(json.dumps(result, indent=2))
    np.save(OUT / "transformer_test_proba.npy", p)
    np.save(OUT / "transformer_val_proba.npy", p_val)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
