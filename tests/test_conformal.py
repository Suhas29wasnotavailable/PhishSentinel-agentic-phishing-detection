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


def test_invalid_inputs_are_rejected():
    with pytest.raises(ValueError):
        ConformalClassifier(0.0)
    with pytest.raises(ValueError):
        ConformalClassifier(0.1).fit([0.9, 0.8], [1, 1])
    with pytest.raises(RuntimeError):
        ConformalClassifier(0.1).predict_set(0.5)
    with pytest.raises(ValueError):
        RiskControlledRouter().fit([0.9], [1])


def test_too_little_data_includes_every_label():
    cp = ConformalClassifier(0.01).fit([0.9, 0.1, 0.8], [1, 0, 1])
    assert cp.predict_set(0.5) == {"phishing", "legitimate"}
    assert cp.decide(0.5) == "escalate"


def test_thresholds_read_back_the_decision_band():
    cal_p, cal_y = synthetic(4000, 9)
    cp = ConformalClassifier(0.05).fit(cal_p, cal_y)
    low, high = cp.thresholds()
    assert cp.decide(max(low - 0.01, 0.0)) == "legitimate"
    assert cp.decide(min(high + 0.01, 1.0)) == "phishing"


def test_binomial_bound_edge_cases():
    assert binomial_upper(3, 0, 0.05) == 1.0
    assert binomial_upper(10, 10, 0.05) == 1.0


def test_router_decides_all_three_ways():
    cal_p, cal_y = synthetic(6000, 10)
    router = RiskControlledRouter(max_miss=0.05, max_false_alarm=0.05).fit(cal_p, cal_y)
    assert router.decide(0.0) == "legitimate"
    assert router.decide(1.0) == "phishing"
    assert router.decide((router.low + router.high) / 2) == "escalate"
