from datetime import datetime
from pathlib import Path

import pytest

from ml_ids.labels import BENIGN, Scan, Schedule

CONFIG = Path(__file__).parents[1] / "configs" / "cicids2017_friday.json"
ATTACKER, VICTIM = "172.16.0.1", "192.168.10.50"


def at(clock):
    return datetime.fromisoformat(f"2017-07-07T{clock}-03:00").timestamp()


@pytest.mark.parametrize(
    "clock, expected",
    [
        ("14:50:59", BENIGN),
        ("14:51:00", "sS"),
        ("14:53:59", "sS"),
        ("14:54:00", "sT"),
        ("15:11:30", "sU"),
        ("15:30:00", BENIGN),
    ],
)
def test_friday_schedule(clock, expected):
    assert Schedule.load(CONFIG).label(at(clock), ATTACKER, VICTIM) == expected


def test_only_attacker_to_victim_is_a_scan():
    schedule = Schedule.load(CONFIG)
    now = at("14:52:00")
    assert schedule.label(now, VICTIM, ATTACKER) == BENIGN
    assert schedule.label(now, "192.168.10.8", VICTIM) == BENIGN


def test_overlapping_scans_are_rejected():
    with pytest.raises(ValueError):
        Schedule({ATTACKER}, {VICTIM}, [Scan("a", 0, 10), Scan("b", 5, 15)])


def test_windows_touching_an_excluded_period():
    schedule = Schedule.load(CONFIG)
    assert not schedule.is_excluded(at("14:56:30"), at("14:57:00"))
    assert schedule.is_excluded(at("14:56:45"), at("14:57:15"))
    assert schedule.is_excluded(at("15:07:30"), at("15:08:00"))
    assert not schedule.is_excluded(at("15:08:00"), at("15:08:30"))


def test_a_dos_marks_the_victim_and_a_scan_does_not():
    schedule = Schedule.load(CONFIG)
    assert schedule.marks(at("16:00:00"), ATTACKER, VICTIM) == [(ATTACKER, "ddos"), (VICTIM, "ddos")]
    assert schedule.marks(at("14:52:00"), ATTACKER, VICTIM) == [(ATTACKER, "sS")]
    assert schedule.marks(at("16:00:00"), "192.168.10.8", VICTIM) == []


def test_hosts_calling_a_control_server_are_infected():
    schedule = Schedule.load(CONFIG)
    server = "205.174.165.73"
    assert schedule.marks(at("16:30:00"), "192.168.10.15", server) == [("192.168.10.15", "botnet")]
    assert schedule.marks(at("16:30:00"), server, "192.168.10.15") == []
