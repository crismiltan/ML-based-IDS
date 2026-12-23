"""Label traffic from a schedule of known attacks. Used for evaluation only.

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
    mark_victim: bool = False  # in a DoS, the host under attack is worth an alert too


class Schedule:
    def __init__(
        self,
        attackers: set[str],
        victims: set[str],
        scans: list[Scan],
        excluded: list[tuple[float, float]] | None = None,
        control_servers: dict[str, str] | None = None,
    ):
        self.control_servers = control_servers or {}  # address -> label of who calls it
        self.excluded = excluded or []
        self.attackers = {str(ip_address(ip)) for ip in attackers}
        self.victims = {str(ip_address(ip)) for ip in victims}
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

        def span(entry: dict) -> tuple[float, float]:
            return local(entry["start"]).timestamp(), (local(entry["end"]) + _MINUTE).timestamp()

        scans = [Scan(entry["label"], *span(entry), entry.get("mark_victim", False)) for entry in raw["scans"]]
        excluded = [span(entry) for entry in raw.get("exclude", [])]
        return cls(
            set(raw["attackers"]),
            set(raw["victims"]),
            scans,
            excluded,
            raw.get("control_servers"),
        )

    def label(self, timestamp: float, src: str, dst: str) -> str:
        """Return the attack that a packet belongs to, or "benign"."""
        scan = self._find(timestamp, src, dst)
        return scan.label if scan else BENIGN

    def marks(self, timestamp: float, src: str, dst: str) -> list[tuple[str, str]]:
        """Return the (host, label) pairs that a packet gives evidence for."""
        if dst in self.control_servers:
            return [(src, self.control_servers[dst])]
        scan = self._find(timestamp, src, dst)
        if scan is None:
            return []
        return [(host, scan.label) for host in ((src, dst) if scan.mark_victim else (src,))]

    def _find(self, timestamp: float, src: str, dst: str) -> Scan | None:
        if src not in self.attackers or dst not in self.victims:
            return None
        for scan in self.scans:
            if scan.start <= timestamp < scan.end:
                return scan
        return None

    def is_excluded(self, start: float, end: float) -> bool:
        """Tell if a window touches a period that must be left out of the evaluation."""
        return any(start < last and end > first for first, last in self.excluded)
