"""The two detectors under comparison: an Isolation Forest and basic rules.

Both learn their thresholds from normal traffic only, for the same false alarm
rate. No attack is needed to train or calibrate, and any gap between them comes
from the method, not from one of them being allowed more alarms.
"""

from collections.abc import Sequence
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .features import FEATURES

# Each rule is "this value is unusually high for one host in one window".
RULES = ("ports_on_one_host", "failed_connections", "protocols", "received_connections")
FORMAT = 2


def to_matrix(rows: Sequence[dict]) -> np.ndarray:
    """Build the model input. Columns outside FEATURES, like src, are ignored."""
    return np.array([[float(row[name]) for name in FEATURES] for row in rows]).reshape(
        -1, len(FEATURES)
    )


def rule_values(matrix: np.ndarray, window_seconds: int) -> np.ndarray:
    column = {name: matrix[:, i] for i, name in enumerate(FEATURES)}
    flows = column["flows_per_second"] * window_seconds
    failed = np.maximum(column["unanswered_ratio"], column["reset_ratio"]) * flows
    return np.column_stack(
        [
            column["max_ports_per_host"],
            failed,
            column["distinct_protocols"],
            column["received_per_second"],
        ]
    )


class Detector:
    def __init__(
        self,
        window_seconds: int,
        false_alarm_rate: float = 0.005,
        seed: int = 0,
        all_hosts: bool = False,
    ):
        if not 0 < false_alarm_rate < 1:
            raise ValueError("false_alarm_rate must be between 0 and 1")
        self.window_seconds = window_seconds
        self.all_hosts = all_hosts  # captures must be read as they were in training
        self.false_alarm_rate = false_alarm_rate
        self.forest = IsolationForest(n_estimators=300, random_state=seed)
        self.model_threshold = np.inf
        self.rule_thresholds = np.full(len(RULES), np.inf)

    def fit(self, normal: np.ndarray) -> "Detector":
        """Train the forest. Call calibrate afterwards, with other normal traffic."""
        self.forest.fit(np.log1p(normal))
        return self

    def calibrate(self, normal: np.ndarray) -> "Detector":
        """Set both sets of thresholds from normal traffic, without retraining."""
        needed = int(np.ceil(1 / self.false_alarm_rate))
        if len(normal) < needed:
            raise ValueError(f"Calibration needs at least {needed} rows, got {len(normal)}")
        self.model_threshold = float(
            np.quantile(self.model_scores(normal), 1 - self.false_alarm_rate, method="higher")
        )
        self.rule_thresholds = self._calibrate_rules(rule_values(normal, self.window_seconds))
        return self

    def _calibrate_rules(self, values: np.ndarray) -> np.ndarray:
        """Use the same quantile in every rule: the lowest that respects the rate."""
        low, high = 0.0, 1.0
        for _ in range(30):
            middle = (low + high) / 2
            thresholds = np.quantile(values, middle, axis=0, method="higher")
            if (values > thresholds).any(axis=1).mean() <= self.false_alarm_rate:
                high = middle
            else:
                low = middle
        return np.quantile(values, high, axis=0, method="higher")

    def model_scores(self, matrix: np.ndarray) -> np.ndarray:
        """Return how anomalous each row is. Higher is more anomalous."""
        return -self.forest.score_samples(np.log1p(matrix))

    def model_alerts(self, matrix: np.ndarray) -> np.ndarray:
        return self.model_scores(matrix) > self.model_threshold

    def rule_alerts(self, matrix: np.ndarray) -> np.ndarray:
        """Return one column per rule, in the order of RULES."""
        return rule_values(matrix, self.window_seconds) > self.rule_thresholds

    def save(self, path: Path) -> None:
        joblib.dump({"format": FORMAT, "features": FEATURES, "detector": self}, path, compress=3)

    @staticmethod
    def load(path: Path) -> "Detector":
        """Load a saved detector. Only open files you trust: they can run code."""
        content = joblib.load(path)
        if content.get("format") != FORMAT or tuple(content["features"]) != FEATURES:
            raise ValueError("This model was made with another version of ml-ids. Train it again.")
        return content["detector"]
