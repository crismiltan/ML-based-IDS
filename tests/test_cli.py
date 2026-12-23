import os
from pathlib import Path

from ml_ids.cli import new_alerts
from ml_ids.detector import Detector
from ml_ids.pcap import newest_capture
from test_features import SCANNER, write_scan

MODEL = Path(__file__).parents[1] / "models" / "cicids2017_monday.joblib"


def test_each_alert_is_reported_once(tmp_path):
    capture = tmp_path / "ids.pcap0"
    write_scan(capture, truncated=True)
    detector, seen = Detector.load(MODEL), set()
    first = new_alerts(detector, capture, seen)
    assert any(SCANNER in line and "ports_on_one_host" in line for line in first)
    assert new_alerts(detector, capture, seen) == []


def test_newest_capture_ignores_other_files(tmp_path):
    for age, name in enumerate(["day.pcap.md5", "ids.pcap1", "ids.pcap0", "old.pcapng"]):
        (tmp_path / name).touch()
        os.utime(tmp_path / name, (1000 - age, 1000 - age))
    assert newest_capture(tmp_path) == tmp_path / "ids.pcap1"
    assert newest_capture(tmp_path / "missing") is None
