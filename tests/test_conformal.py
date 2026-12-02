"""Conformal prediction and risk-controlled routing."""
import random

import pytest

from phishsentinel.conformal import (ConformalClassifier, RiskControlledRouter, binomial_upper,
                                     coverage)


def synthetic(n, seed):
    """A noisy but informative classifier: P(phishing) drawn around the true label."""
    r = random.Random(seed)
    probs, labels = [], []
    for _ in range(n):
        y = int(r.random() < 0.4)
        p = min(max(r.gauss(0.75 if y else 0.25, 0.2), 0.0), 1.0)
        probs.append(p)
        labels.append(y)
    return probs, labels


@pytest.mark.parametrize("alpha", [0.02, 0.05, 0.1])
def test_coverage_holds_per_class_on_fresh_data(alpha):
    cal_p, cal_y = synthetic(4000, 1)
    test_p, test_y = synthetic(20000, 2)
    cov = coverage(ConformalClassifier(alpha).fit(cal_p, cal_y), test_p, test_y)
    slack = 0.01
    assert cov["coverage_phishing"] >= 1 - alpha - slack
    assert cov["coverage_legitimate"] >= 1 - alpha - slack


def test_smaller_alpha_escalates_more():
    # Over the range where both classes stay in play: at large alpha sets can also come out *empty*,
    # which escalates too, so the relationship is not monotone there.
    cal_p, cal_y = synthetic(4000, 3)
    test_p, test_y = synthetic(5000, 4)
    rates = [coverage(ConformalClassifier(a).fit(cal_p, cal_y), test_p, test_y)["escalation_rate"]
             for a in (0.1, 0.05, 0.02)]
    assert rates == sorted(rates)


def test_clopper_pearson_matches_known_values():
    # 0 events in 100 trials: the exact 95% upper bound is 1 - 0.05 ** (1 / 100).
    assert binomial_upper(0, 100, 0.05) == pytest.approx(1 - 0.05 ** 0.01, rel=1e-6)
    assert binomial_upper(5, 100, 0.05) == pytest.approx(0.1023, abs=5e-4)


def test_router_controls_the_miss_rate_on_fresh_data():
    cal_p, cal_y = synthetic(6000, 5)
    test_p, test_y = synthetic(30000, 6)
    router = RiskControlledRouter(max_miss=0.02, max_false_alarm=0.02, delta=0.05).fit(cal_p, cal_y)
    phish = [p for p, y in zip(test_p, test_y) if y == 1]
    legit = [p for p, y in zip(test_p, test_y) if y == 0]
    assert sum(router.decide(p) == "legitimate" for p in phish) / len(phish) <= 0.02
    assert sum(router.decide(p) == "phishing" for p in legit) / len(legit) <= 0.02
    assert router.low < router.high


def test_router_refuses_to_auto_decide_when_the_data_cannot_certify_it():
    cal_p, cal_y = synthetic(200, 7)
    router = RiskControlledRouter(max_miss=0.001, max_false_alarm=0.001).fit(cal_p, cal_y)
    assert router.decide(0.5) == "escalate"
    assert router.low == 0.0
