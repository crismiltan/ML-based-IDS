"""Command line: train, calibrate and use the detectors."""

import argparse
import csv
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from .detector import MODELS, RULES, Detector, to_matrix
from .features import extract
from .pcap import newest_capture, read_packets

TRAIN_SHARE = 0.7  # the rest, which is later in time, sets the thresholds


def load_rows(path: Path, window_seconds: int, all_hosts: bool = False) -> list[dict]:
    """Read a capture, or a feature table made with the same options."""
    if path.suffix.lower() == ".csv":
        with path.open(newline="", encoding="utf-8") as stream:
            return list(csv.DictReader(stream))
    with path.open("rb") as stream:
        return list(extract(read_packets(stream), window_seconds, all_hosts=all_hosts))


def split_by_time(rows: list[dict], share: float) -> tuple[list[dict], list[dict]]:
    """Split without sharing any window between the two parts."""
    windows = sorted({int(row["window_start"]) for row in rows})
    if len(windows) < 2:
        raise ValueError("The capture is too short: it has fewer than two windows")
    cut = windows[min(max(int(len(windows) * share), 1), len(windows) - 1)]
    before = [row for row in rows if int(row["window_start"]) < cut]
    return before, [row for row in rows if int(row["window_start"]) >= cut]


def train(args: argparse.Namespace) -> None:
    rows = load_rows(args.normal, args.window, args.all_hosts)
    training, calibration = split_by_time(rows, TRAIN_SHARE)
    detector = Detector(args.window, args.false_alarm_rate, all_hosts=args.all_hosts)
    detector.fit(to_matrix(training)).calibrate(to_matrix(calibration))
    detector.save(args.model)
    print(f"Trained on {len(training)} rows, calibrated on {len(calibration)}: {args.model}")


def calibrate(args: argparse.Namespace) -> None:
    detector = Detector.load(args.model)
    if args.false_alarm_rate is not None:
        detector.false_alarm_rate = args.false_alarm_rate
    rows = load_rows(args.normal, detector.window_seconds, detector.all_hosts)
    detector.calibrate(to_matrix(rows)).save(args.output)
    print(f"Calibrated on {len(rows)} rows: {args.output}")


def detect(args: argparse.Namespace) -> None:
    detector = Detector.load(args.model)
    rows = load_rows(args.capture, detector.window_seconds, detector.all_hosts)
    matrix = to_matrix(rows)
    writer = csv.writer(sys.stdout)
    writer.writerow(["time_utc", "src", *MODELS, "rules"])
    if not rows:
        return
    alerts = detector.model_alerts(matrix)
    models = np.column_stack([alerts[name] for name in MODELS])
    for row, model, rules in zip(rows, models, detector.rule_alerts(matrix)):
        if model.any() or rules.any():
            moment = datetime.fromtimestamp(int(row["window_start"]), timezone.utc)
            fired = "+".join(name for name, hit in zip(RULES, rules) if hit)
            writer.writerow([f"{moment:%Y-%m-%dT%H:%M:%SZ}", row["src"], *model.astype(int), fired])


def new_alerts(detector: Detector, capture: Path, seen: set) -> list[str]:
    """Describe the alerts that are not in `seen` yet, and add them to it."""
    rows = load_rows(capture, detector.window_seconds, detector.all_hosts)
    if not rows:
        return []
    matrix = to_matrix(rows)
    knn = detector.model_alerts(matrix)["knn"]
    lines = []
    for row, model, rules, reason in zip(
        rows, knn, detector.rule_alerts(matrix), detector.main_feature(matrix)
    ):
        key = (int(row["window_start"]), row["src"])
        if key in seen or not (model or rules.any()):
            continue
        seen.add(key)
        fired = [name for name, hit in zip(RULES, rules) if hit]
        moment = datetime.fromtimestamp(key[0], timezone.utc)
        lines.append(
            f"ALERT  {moment:%H:%M:%S} UTC  {key[1]:<15}  main feature: {reason}"
            f"  detectors: {', '.join(['knn'] * bool(model) + fired)}"
        )
    return lines


def watch(args: argparse.Namespace) -> None:
    detector = Detector.load(args.model)
    print(f"Watching {args.folder}. Press Ctrl+C to stop.", flush=True)
    seen: set = set()
    try:
        while True:
            capture = newest_capture(args.folder)
            if capture and capture.stat().st_size:
                for line in new_alerts(detector, capture, seen):
                    print(line, flush=True)
            time.sleep(args.every)
    except KeyboardInterrupt:
        print()


def main() -> None:
    parser = argparse.ArgumentParser(prog="ml-ids", description=__doc__)
    commands = parser.add_subparsers(required=True)

    sub = commands.add_parser("train", help="train on a capture of normal traffic")
    sub.add_argument("normal", type=Path)
    sub.add_argument("model", type=Path)
    sub.add_argument("--window", type=int, default=30, help="window length in seconds")
    sub.add_argument("--false-alarm-rate", type=float, default=0.005)
    sub.add_argument(
        "--all-hosts", action="store_true", help="keep public addresses that only receive"
    )
    sub.set_defaults(run=train)

    sub = commands.add_parser("calibrate", help="adapt the thresholds to your own network")
    sub.add_argument("model", type=Path)
    sub.add_argument("normal", type=Path, help="capture of normal traffic of your network")
    sub.add_argument("output", type=Path)
    sub.add_argument("--false-alarm-rate", type=float)
    sub.set_defaults(run=calibrate)

    sub = commands.add_parser("detect", help="print the alerts of a capture as CSV")
    sub.add_argument("model", type=Path)
    sub.add_argument("capture", type=Path)
    sub.set_defaults(run=detect)

    sub = commands.add_parser("watch", help="follow a growing capture and print new alerts")
    sub.add_argument("model", type=Path)
    sub.add_argument("folder", type=Path, help="its newest capture is the one that is read")
    sub.add_argument("--every", type=float, default=5, help="seconds between two readings")
    sub.set_defaults(run=watch)

    args = parser.parse_args()
    try:
        args.run(args)
    except (OSError, ValueError) as error:
        parser.exit(1, f"ml-ids: {error}\n")


if __name__ == "__main__":
    main()
