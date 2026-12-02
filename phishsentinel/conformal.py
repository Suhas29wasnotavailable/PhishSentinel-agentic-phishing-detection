"""Conformal prediction: decide automatically only when the error rate is guaranteed.

PhishSentinel already routes ambiguous emails to the LLM agents, using two hand-chosen probability
thresholds (0.15 and 0.85). Thresholds like that say nothing about how often the fast path is wrong.
Split conformal prediction replaces them with a statement that holds by construction:

    For a new email drawn like the calibration emails, the prediction set contains its true label
    with probability at least 1 - alpha.

The prediction set is ``{"phishing"}``, ``{"legitimate"}``, both, or neither. A single label is a
confident verdict; both labels means the model cannot rule either out at this error rate, which is
exactly the email the expensive deep path exists for. So ``alpha`` becomes the knob a SOC actually
wants -- "never miss more than 1% of phishing on the fast path" -- and the escalation rate is what it
costs, measured rather than chosen.

This class is **Mondrian** (class-conditional): a separate quantile per true class. The plain version
guarantees coverage on average over the mix, which lets it under-cover the rarer class; per-class
quantiles guarantee 1 - alpha for phishing emails and for legitimate emails separately.

The guarantee assumes the calibration emails and future emails are exchangeable. It does not survive
a distribution shift such as a new phishing campaign, which is why the calibration set should be
refreshed from recent mail.

Pure Python, like the rest of the core.

Reference: Vovk, Gammerman & Shafer, *Algorithmic Learning in a Random World* (2005); Angelopoulos
& Bates, "A Gentle Introduction to Conformal Prediction" (2021).
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence

__all__ = ["LEGITIMATE", "PHISHING", "ConformalClassifier", "RiskControlledRouter", "binomial_upper"]

PHISHING = "phishing"
LEGITIMATE = "legitimate"


class ConformalClassifier:
    """Wraps any model that outputs P(phishing).

    Args:
        alpha: Target miscoverage. 0.01 means the set misses the true label at most 1% of the time,
            for each class separately.
    """

    def __init__(self, alpha: float = 0.01) -> None:
        if not 0.0 < alpha < 1.0:
            raise ValueError("alpha must be between 0 and 1")
        self.alpha = alpha
        self.quantiles: dict[int, float] = {}
        self.n: dict[int, int] = {}

    def fit(self, probabilities: Iterable[float], labels: Iterable[int]) -> ConformalClassifier:
        """Calibrate on emails the model was *not* trained on. Labels: 1 phishing, 0 legitimate."""
        scores: dict[int, list[float]] = {0: [], 1: []}
        for p, y in zip(probabilities, labels, strict=True):
            scores[int(y)].append(_nonconformity(float(p), int(y)))
        for label, values in scores.items():
            if not values:
                raise ValueError(f"no calibration examples of class {label}")
            values.sort()
            n = len(values)
            rank = math.ceil((n + 1) * (1 - self.alpha))
            # With too few examples the guarantee needs a quantile beyond the data: include everything.
            self.quantiles[label] = math.inf if rank > n else values[rank - 1]
            self.n[label] = n
        return self

    def predict_set(self, probability: float) -> frozenset[str]:
        """Every label the model cannot rule out at this alpha."""
        if not self.quantiles:
            raise RuntimeError("call fit() first")
        out = set()
        if _nonconformity(probability, 1) <= self.quantiles[1]:
            out.add(PHISHING)
        if _nonconformity(probability, 0) <= self.quantiles[0]:
            out.add(LEGITIMATE)
        return frozenset(out)

    def decide(self, probability: float) -> str:
        """``phishing``, ``legitimate``, or ``escalate`` when the set is not a single label."""
        labels = self.predict_set(probability)
        return next(iter(labels)) if len(labels) == 1 else "escalate"

    def thresholds(self) -> tuple[float, float]:
        """The equivalent probability band: auto-decide below the first or above the second.

        Useful for reading the calibrated policy as the two numbers it replaces.
        """
        legit_up_to = 1.0 - self.quantiles[1]  # phishing excluded when p < this
        phish_from = self.quantiles[0]  # legitimate excluded when p > this
        return legit_up_to, phish_from


def _nonconformity(p_phishing: float, label: int) -> float:
    """How strange the label looks: one minus the probability the model gave it."""
    return 1.0 - (p_phishing if label == 1 else 1.0 - p_phishing)


def coverage(model: ConformalClassifier, probabilities: Sequence[float],
             labels: Sequence[int]) -> dict[str, float]:
    """Empirical per-class coverage and the escalation rate on a held-out set."""
    hit = {0: 0, 1: 0}
    count = {0: 0, 1: 0}
    escalated = 0
    for p, y in zip(probabilities, labels, strict=True):
        labels_in = model.predict_set(p)
        count[y] += 1
        hit[y] += (PHISHING if y == 1 else LEGITIMATE) in labels_in
        escalated += len(labels_in) != 1
    return {
        "coverage_phishing": hit[1] / max(count[1], 1),
        "coverage_legitimate": hit[0] / max(count[0], 1),
        "escalation_rate": escalated / max(len(labels), 1),
    }


# --------------------------------------------------------------------------- risk control


def binomial_upper(k: int, n: int, delta: float) -> float:
    """Exact (Clopper-Pearson) one-sided upper confidence bound on a rate from k events in n.

    The smallest p with P(Binomial(n, p) <= k) <= delta, found by bisection on the exact binomial
    tail. Pure Python, so the core keeps no dependencies.
    """
    if n == 0:
        return 1.0
    if k >= n:
        return 1.0

    def tail(p: float) -> float:  # P(X <= k)
        if p <= 0.0:
            return 1.0
        if p >= 1.0:
            return 0.0
        log_p, log_q = math.log(p), math.log1p(-p)
        terms = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
                 + i * log_p + (n - i) * log_q for i in range(k + 1)]
        top = max(terms)
        return math.exp(top) * sum(math.exp(t - top) for t in terms)

    lo, hi = k / n, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2
        if tail(mid) > delta:
            lo = mid
        else:
            hi = mid
    return hi


class RiskControlledRouter:
    """Choose the auto-decide band so the fast path's error rates are bounded with high confidence.

    Coverage is not quite the guarantee a security team asks for. What they ask is: *of all phishing
    email, what fraction does the fast path wave through?* -- and separately, of all legitimate mail,
    what fraction does it block. This router controls both directly, in the Learn-then-Test
    framework (Angelopoulos, Bates, Candès, Jordan & Lei, 2021):

    * ``low`` is the largest threshold such that the exact upper confidence bound on
      P(probability <= low | phishing) is at most ``max_miss`` -- emails below it are auto-cleared;
    * ``high`` is the smallest threshold such that the bound on P(probability >= high | legitimate)
      is at most ``max_false_alarm`` -- emails above it are auto-flagged;
    * everything between is escalated.

    Thresholds are scanned in order from the safe end and the scan stops at the first failure
    (fixed-sequence testing), which is what makes the joint guarantee hold without a multiplicity
    correction: with probability at least ``1 - delta`` over the calibration draw, each rate is at
    most its target on future exchangeable email.
    """

    def __init__(self, max_miss: float = 0.005, max_false_alarm: float = 0.005,
                 delta: float = 0.05) -> None:
        self.max_miss = max_miss
        self.max_false_alarm = max_false_alarm
        self.delta = delta
        self.low = 0.0
        self.high = 1.0

    def fit(self, probabilities: Iterable[float], labels: Iterable[int]) -> RiskControlledRouter:
        phish = sorted(p for p, y in zip(probabilities, labels, strict=True) if y == 1)
        legit = sorted((p for p, y in zip(probabilities, labels, strict=False) if y == 0),
                       reverse=True)
        if not phish or not legit:
            raise ValueError("calibration needs both classes")
        # Each test is Bonferroni-split across the two error types, so both hold jointly.
        each = self.delta / 2

        self.low = 0.0
        for k, p in enumerate(phish):  # auto-clearing everything <= p misses k + 1 phishing emails
            if binomial_upper(k + 1, len(phish), each) > self.max_miss:
                break
            self.low = p
        self.high = 1.0
        for k, p in enumerate(legit):
            if binomial_upper(k + 1, len(legit), each) > self.max_false_alarm:
                break
            self.high = p
        if self.high <= self.low:  # the two auto regions met: nothing needs escalating
            self.high = self.low
        return self

    def decide(self, probability: float) -> str:
        if probability <= self.low and probability < self.high:
            return LEGITIMATE
        if probability >= self.high:
            return PHISHING
        return "escalate"
