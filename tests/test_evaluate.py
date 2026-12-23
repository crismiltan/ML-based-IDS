import numpy as np
import pytest

from ml_ids.evaluate import evaluate, metrics
from ml_ids.features import FEATURES
from ml_ids.labels import Schedule


def test_metrics():
    attack = np.array([True, True, False, False, False])
    alert = np.array([True, False, True, False, False])
    assert metrics(attack, alert) == {
        "precision": 0.5,
        "recall": 0.5,
        "false_alarm_rate": pytest.approx(1 / 3),
        "false_alarms": 1,
    }


class FakeDetector:
    """The forest sees every port count over 10; the rules never fire."""

    window_seconds = 30

    def model_alerts(self, matrix):
        return {"forest": matrix[:, FEATURES.index("distinct_ports")] > 10}

    def rule_alerts(self, matrix):
        return np.zeros((len(matrix), 3), dtype=bool)


def row(start, ports, label):
    return dict.fromkeys(FEATURES, 0) | {
        "window_start": start, "distinct_ports": ports, "label": label,
    }


def test_excluded_windows_and_scan_types():
    rows = [
        row(0, 50, "sS"), row(30, 5, "sS"), row(60, 50, "sU"),
        row(90, 1, "benign"), row(300, 99, "benign"),
    ]
    schedule = Schedule(set(), set(), [], excluded=[(310, 320)])
    results = {(r["method"], r["scan"]): r for r in evaluate(FakeDetector(), rows, schedule)}
    assert results["forest", "all"]["windows"] == 3
    assert results["forest", "all"]["false_alarms"] == 0
    assert results["forest", "sS"]["recall"] == 0.5
    assert results["forest", "sU"]["recall"] == 1
    assert results["rules", "all"]["recall"] == 0
