"""Label traffic from a schedule of known scans. Used for evaluation only.

IP addresses are used here to know the ground truth. They must never be passed
to the model as features.
"""

import json
from datetime import datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import NamedTuple
from zoneinfo import ZoneInfo

BENIGN = "benign"
_MINUTE = timedelta(minutes=1)


class Scan(NamedTuple):
    label: str
    start: float
    end: float


class Schedule:
    def __init__(self, attackers: set[str], victims: set[str], scans: list[Scan]):
        self.attackers = {ip_address(ip) for ip in attackers}
        self.victims = {ip_address(ip) for ip in victims}
        self.scans = sorted(scans, key=lambda scan: scan.start)
        for previous, current in zip(self.scans, self.scans[1:]):
            if current.start < previous.end:
                raise ValueError(f"Overlapping scans: {previous.label}, {current.label}")

    @classmethod
    def load(cls, path: Path) -> "Schedule":
        """Read a schedule whose times are local, to the minute, end included."""
        raw = json.loads(path.read_text(encoding="utf-8"))
        zone = ZoneInfo(raw["timezone"])

        def local(clock: str) -> datetime:
            return datetime.fromisoformat(f"{raw['date']}T{clock}").replace(tzinfo=zone)

        scans = [
            Scan(s["label"], local(s["start"]).timestamp(), (local(s["end"]) + _MINUTE).timestamp())
            for s in raw["scans"]
        ]
        return cls(set(raw["attackers"]), set(raw["victims"]), scans)

    def label(self, timestamp: float, src: str, dst: str) -> str:
        """Return the scan type of a packet sent by the attacker, or "benign"."""
        if ip_address(src) not in self.attackers or ip_address(dst) not in self.victims:
            return BENIGN
        for scan in self.scans:
            if scan.start <= timestamp < scan.end:
                return scan.label
        return BENIGN
