import csv
import io
import sys

import numpy as np
import pytest

from ml_ids import cli
from ml_ids.detector import RULES, Detector, to_matrix
from ml_ids.features import FEATURES
from ml_ids.pcap import PcapWriter
from test_features import SCANNER, SERVER, SYN, tcp

QUIET = dict.fromkeys(FEATURES, 0.0) | {"distinct_ports": 2, "distinct_hosts": 3, "distinct_protocols": 1}


def normal(count, seed=0):
    rng = np.random.default_rng(seed)
    rows = []
    for _ in range(count):
        ports = int(rng.integers(1, 6))
        rows.append(
            QUIET
            | {
                "flows_per_second": rng.uniform(0.05, 1),
                "distinct_ports": ports,
                "max_ports_per_host": int(rng.integers(1, ports + 1)),
                "distinct_hosts": int(rng.integers(1, 20)),
                "unanswered_ratio": rng.uniform(0, 0.2),
                "udp_ratio": rng.uniform(0, 0.6),
                "packets_per_flow": rng.uniform(4, 30),
                "bytes_per_flow": rng.uniform(300, 30_000),
            }
        )
    return rows


SCAN = QUIET | {
    "flows_per_second": 100, "distinct_ports": 1000, "distinct_hosts": 1,
    "max_ports_per_host": 1000, "reset_ratio": 0.99, "packets_per_flow": 2, "bytes_per_flow": 120,
}


@pytest.fixture(scope="module")
def detector():
    return Detector(60, 0.01).fit(to_matrix(normal(2000))).calibrate(to_matrix(normal(1000, 1)))


def test_all_detect_a_fast_scan(detector):
    scan = to_matrix([SCAN])
    assert all(alert.all() for alert in detector.model_alerts(scan).values())
    assert detector.rule_alerts(scan).any()


def test_only_knn_keeps_growing_beyond_the_training_range(detector):
    floods = to_matrix([QUIET | {"received_per_second": n} for n in (100, 10_000)])
    scores = detector.model_scores(floods)
    assert scores["forest"][0] == scores["forest"][1]
    assert scores["knn"][1] > scores["knn"][0]


def test_a_flooded_server_fires_only_the_dos_rule(detector):
    victim = to_matrix([QUIET | {"received_per_second": 98}])
    [fired] = detector.rule_alerts(victim)
    assert [name for name, hit in zip(RULES, fired) if hit] == ["received_connections"]


def test_the_main_feature_explains_the_alert(detector):
    flood = normal(1)[0] | {"received_per_second": 98}
    assert detector.main_feature(to_matrix([flood])) == ["received_per_second"]


def test_all_respect_the_false_alarm_rate_when_calibrating(detector):
    calibration = to_matrix(normal(1000, 1))
    for alert in detector.model_alerts(calibration).values():
        assert 0 < alert.mean() <= 0.01
    assert detector.rule_alerts(calibration).any(axis=1).mean() <= 0.01


def test_addresses_do_not_change_the_input():
    assert (to_matrix([SCAN | {"src": "1.1.1.1"}]) == to_matrix([SCAN | {"src": "9.9.9.9"}])).all()


def test_calibration_needs_enough_rows(detector):
    with pytest.raises(ValueError, match="at least 200"):
        Detector(60, 0.005).calibrate(to_matrix(normal(199)))


def test_saved_detector_gives_the_same_scores(detector, tmp_path):
    detector.save(tmp_path / "m.joblib")
    loaded = Detector.load(tmp_path / "m.joblib")
    matrix = to_matrix(normal(20, 2) + [SCAN])
    for name, scores in detector.model_scores(matrix).items():
        assert (loaded.model_scores(matrix)[name] == scores).all()
    assert (loaded.rule_thresholds == detector.rule_thresholds).all()


def test_split_never_shares_a_window():
    rows = [{"window_start": str(w)} for w in (0, 0, 60, 60, 120, 120)]
    before, after = cli.split_by_time(rows, 0.5)
    assert {r["window_start"] for r in before} == {"0"}
    assert {r["window_start"] for r in after} == {"60", "120"}


def run(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["ml-ids", *map(str, args)])
    cli.main()


def test_train_calibrate_and_detect(monkeypatch, tmp_path, capsys):
    table = tmp_path / "normal.csv"
    with table.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, ["window_start", "src", *FEATURES])
        writer.writeheader()
        for i, row in enumerate(normal(1500)):
            writer.writerow(row | {"window_start": i // 10 * 60, "src": "10.0.0.1"})
    capture = tmp_path / "scan.pcap"
    with capture.open("wb") as stream:
        out = PcapWriter(stream, linktype=101)
        for port in range(1, 1001):
            out.write(tcp(port / 100, SCANNER, 50000, SERVER, port, SYN))

    run(monkeypatch, "train", table, tmp_path / "a.joblib")
    run(monkeypatch, "calibrate", tmp_path / "a.joblib", table, tmp_path / "b.joblib")
    capsys.readouterr()
    run(monkeypatch, "detect", tmp_path / "b.joblib", capture)
    alerts = {row["src"]: row for row in csv.DictReader(io.StringIO(capsys.readouterr().out))}
    alert = alerts[SCANNER]
    assert (alert["forest"], alert["knn"]) == ("1", "1")
    assert "ports_on_one_host" in alert["rules"]
