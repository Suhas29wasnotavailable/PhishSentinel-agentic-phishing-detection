"""The notebook's dataset split, reproduced exactly, so new models are scored on the same 3,487 emails.

Same cleaning (drop rows under 20 characters or over 20,000, de-duplicate on text) and the same two
stratified splits with seed 42 as section 3 of the notebook. ``check_split()`` asserts the sizes the
notebook reports, so a silent change to either side fails loudly.
"""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

from phishsentinel.text import normalize

ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT / "data" / "Phishing_Email.csv"
SEED = 42
SIZES = {"train": 11_156, "val": 2_789, "test": 3_487}


def load_splits() -> dict[str, pd.DataFrame]:
    raw = pd.read_csv(DATA_PATH)
    df = raw.rename(columns={"Email Text": "text", "Email Type": "type"})[["text", "type"]].dropna()
    df["text"] = df["text"].astype(str)
    df = df[df.text.str.strip().str.len() > 20].drop_duplicates("text")
    df = df[df.text.str.len() < 20_000].reset_index(drop=True)
    df["label"] = (df["type"] == "Phishing Email").astype(int)
    train_full, test = train_test_split(df, test_size=0.20, stratify=df.label, random_state=SEED)
    train, val = train_test_split(train_full, test_size=0.20, stratify=train_full.label,
                                  random_state=SEED)
    return {"train": train, "val": val, "test": test}


def check_split(splits: dict[str, pd.DataFrame]) -> None:
    got = {k: len(v) for k, v in splits.items()}
    assert got == SIZES, f"split drifted from the notebook's: {got} != {SIZES}"


def ml_preprocess(text: str, defend: bool = True) -> str:
    """The notebook's preprocessing for the TF-IDF model."""
    t = normalize(text) if defend else text
    t = re.sub(r"([^\w\s])", r" \1 ", t.lower())
    return re.sub(r"\s+", " ", t).strip()
