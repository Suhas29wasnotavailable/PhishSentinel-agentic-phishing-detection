"""The notebook's evasion attacks (section 11.4), importable so every model faces identical text."""

from __future__ import annotations

import random
import re

HOMO = {"a": "а", "e": "е", "o": "о", "c": "с", "p": "р", "i": "і", "s": "ѕ", "x": "х", "y": "у", "j": "ј"}


def homoglyph_attack(text: str, rate: float = 0.9, seed: int = 0) -> str:
    r = random.Random(seed)
    return "".join(HOMO[ch] if ch in HOMO and r.random() < rate else ch for ch in text)


def zero_width_attack(text: str, rate: float = 0.9, seed: int = 0) -> str:
    r = random.Random(seed)
    return re.sub(
        r"\b(\w{3,})\b",
        lambda m: "​".join(m.group(1)[k:k + 2] for k in range(0, len(m.group(1)), 2))
        if r.random() < rate else m.group(1),
        text,
    )


def combined_attack(text: str, seed: int = 0) -> str:
    return zero_width_attack(homoglyph_attack(text, seed=seed), seed=seed)


ATTACKS = {
    "none": lambda t, seed: t,
    "homoglyph": lambda t, seed: homoglyph_attack(t, seed=seed),
    "zero-width": lambda t, seed: zero_width_attack(t, seed=seed),
    "combined": lambda t, seed: combined_attack(t, seed=seed),
}
