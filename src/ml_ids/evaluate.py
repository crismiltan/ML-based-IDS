"""Compare the model and the rules on a labelled feature table."""

import argparse
import csv
from collections.abc import Sequence
from pathlib import Path

import numpy as np

from .detector import Detector, to_matrix
from .labels import BENIGN, Schedule


def metrics(attack: np.ndarray, alert: np.ndarray) -> dict[str, float]:
    hits = int((attack & alert).sum())
    false_alarms = int((~attack & alert).sum())
    return {
        "precision": hits / (hits + false_alarms) if hits + false_alarms else 0.0,
        "recall": hits / int(attack.sum()) if attack.any() else 0.0,
        "false_alarm_rate": false_alarms / int((~attack).sum()) if (~attack).any() else 0.0,
        "false_alarms": false_alarms,
    }


def evaluate(detector: Detector, rows: Sequence[dict], schedule: Schedule) -> list[dict]:
    """Return one row per method and scan type, plus one per method for all of them."""
    size = detector.window_seconds
    kept = [
        row
        for row in rows
        if not schedule.is_excluded(int(row["window_start"]), int(row["window_start"]) + size)
    ]
    if not kept:
        raise ValueError("No rows are left to evaluate")
    matrix = to_matrix(kept)
    labels = np.array([row["label"] for row in kept])
    attack = labels != BENIGN
    alerts = {
        "model": detector.model_alerts(matrix),
        "rules": detector.rule_alerts(matrix).any(axis=1),
    }
    results = []
    for method, alert in alerts.items():
        results.append({"method": method, "scan": "all", "windows": int(attack.sum())})
        results[-1] |= metrics(attack, alert)
        for scan in sorted(set(labels[attack])):
            chosen = labels == scan
            results.append({"method": method, "scan": scan, "windows": int(chosen.sum())})
            results[-1]["recall"] = float(alert[chosen].mean())
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("table", type=Path, help="CSV from ml-ids-features --schedule")
    parser.add_argument("schedule", type=Path)
    args = parser.parse_args()
    with args.table.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    results = evaluate(Detector.load(args.model), rows, Schedule.load(args.schedule))
    print(f"{'method':8}{'scan':14}{'windows':>8}{'recall':>8}{'precision':>11}{'false alarms':>14}")
    for row in results:
        line = f"{row['method']:8}{row['scan']:14}{row['windows']:8}{row['recall']:8.2f}"
        if "precision" in row:
            alarms = f"{row['false_alarms']} ({row['false_alarm_rate']:.2%})"
            line += f"{row['precision']:11.2f}{alarms:>14}"
        print(line)


if __name__ == "__main__":
    main()
