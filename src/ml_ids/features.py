"""Turn a capture into one row of behaviour per host and time window.

The flows that a host starts and the ones it receives are measured apart. Mixed
together, a busy server answering many clients would look like it is scanning
their ephemeral ports.

Public addresses that only receive get no row by default. They are mostly sites
that someone visited, and there are so many that they would hide the network.
"""

import argparse
import csv
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path

from .decode import TCP, UDP, Headers, decode
from .labels import BENIGN, Schedule
from .pcap import Packet, read_packets

# Model inputs. They describe behaviour only: no addresses and no port numbers.
FEATURES = (
    "flows_per_second",
    "distinct_ports",
    "distinct_hosts",
    "max_ports_per_host",
    "distinct_protocols",
    "unanswered_ratio",
    "reset_ratio",
    "odd_start_ratio",
    "udp_ratio",
    "packets_per_flow",
    "bytes_per_flow",
    "received_per_second",
    "distinct_sources",
)
METADATA = ("window_start", "src")

_NS = 1_000_000_000
_GRACE_NS = 5 * _NS  # how long a window waits for late packets
_IDLE_NS = 300 * _NS  # silence after which a flow is forgotten
_SYN, _RST, _ACK = 0x02, 0x04, 0x10

Labeller = Callable[[float, str, str], list[tuple[str, str]]]  # see Schedule.marks
FlowKey = tuple[str, int | None, str, int | None, int]


class _Flow:
    """What one flow did inside one window."""

    __slots__ = ("packets", "bytes", "answered", "reset", "odd_start")

    def __init__(self) -> None:
        self.packets = self.bytes = 0
        self.answered = self.reset = self.odd_start = False


class _Window:
    def __init__(self) -> None:
        self.flows: dict[str, dict[FlowKey, _Flow]] = {}
        self.labels: dict[str, Counter[str]] = {}


def extract(
    packets: Iterable[Packet],
    window_seconds: int = 30,
    labeller: Labeller | None = None,
    all_hosts: bool = False,
) -> Iterator[dict]:
    """Yield one row per host and window. With a labeller, rows have a "label"."""
    size = window_seconds * _NS
    windows: dict[int, _Window] = {}
    last_seen: dict[FlowKey, int] = {}  # keys are oriented from the flow's initiator
    newest = next_purge = 0

    for packet in packets:
        headers = decode(packet.linktype, packet.data)
        if headers is None:
            continue
        ts = packet.ts_ns
        if ts > newest:
            newest = ts
            for start in sorted(windows):
                if start + size + _GRACE_NS > newest:
                    break
                yield from _rows(start, windows.pop(start), window_seconds, labeller, all_hosts)
            if newest >= next_purge:
                last_seen = {k: t for k, t in last_seen.items() if newest - t < _IDLE_NS}
                next_purge = newest + _IDLE_NS

        start = ts - ts % size
        if start + size + _GRACE_NS <= newest:
            continue  # later than the grace period: its window is already closed
        window = windows.setdefault(start, _Window())

        key, from_initiator, is_new = _orient(headers, last_seen, ts)
        last_seen[key] = ts
        flow = window.flows.setdefault(key[0], {}).setdefault(key, _Flow())
        flow.packets += 1
        flow.bytes += packet.orig_len
        if not from_initiator:
            flow.answered = True
            flow.reset |= bool((headers.tcp_flags or 0) & _RST)
        elif is_new and headers.tcp_flags is not None:
            flow.odd_start = headers.tcp_flags & (_SYN | _ACK | _RST) != _SYN
        if labeller is not None:
            for host, label in labeller(ts / _NS, headers.src, headers.dst):
                window.labels.setdefault(host, Counter())[label] += 1

    for start in sorted(windows):
        yield from _rows(start, windows[start], window_seconds, labeller, all_hosts)


def _orient(
    headers: Headers, last_seen: dict[FlowKey, int], ts: int
) -> tuple[FlowKey, bool, bool]:
    """Return the flow key, whether its initiator sent this packet, and if it is new."""
    src, dst, proto, sport, dport, flags = headers
    forward: FlowKey = (src, sport, dst, dport, proto)
    backward: FlowKey = (dst, dport, src, sport, proto)
    for key, is_forward in ((forward, True), (backward, False)):
        if key in last_seen and ts - last_seen[key] < _IDLE_NS:
            return key, is_forward, False
    if flags is not None and flags & (_SYN | _ACK) == _SYN | _ACK:
        return backward, False, True  # an answer whose question was not captured
    return forward, True, True


@lru_cache(maxsize=65_536)
def _is_private(address: str) -> bool:
    return ip_address(address).is_private


def _rows(
    start: int, window: _Window, seconds: int, labeller: Labeller | None, all_hosts: bool
) -> Iterator[dict]:
    received: Counter[str] = Counter()
    sources: dict[str, set[str]] = {}
    for src, flows in window.flows.items():
        for key in flows:
            received[key[2]] += 1
            sources.setdefault(key[2], set()).add(src)

    receivers = {host for host in received if all_hosts or _is_private(host)}
    for src in sorted(window.flows.keys() | receivers):
        flows = window.flows.get(src, {})
        ports = {(key[4], key[3]) for key in flows if key[3] is not None}
        host_ports = {(key[2], key[4], key[3]) for key in flows if key[3] is not None}
        per_host = Counter(host for host, _, _ in host_ports)
        tcp = sum(key[4] == TCP for key in flows)
        started = len(flows)
        total = started or 1  # a host that only receives gets zeros, not an error
        values = flows.values()
        row = {
            "window_start": start // _NS,
            "src": src,
            "flows_per_second": started / seconds,
            "distinct_ports": len(ports),
            "distinct_hosts": len({key[2] for key in flows}),
            "max_ports_per_host": max(per_host.values(), default=0),
            "distinct_protocols": len({key[4] for key in flows}),
            "unanswered_ratio": sum(not flow.answered for flow in values) / total,
            "reset_ratio": sum(flow.reset for flow in values) / tcp if tcp else 0.0,
            "odd_start_ratio": sum(flow.odd_start for flow in values) / tcp if tcp else 0.0,
            "udp_ratio": sum(key[4] == UDP for key in flows) / total,
            "packets_per_flow": sum(flow.packets for flow in values) / total,
            "bytes_per_flow": sum(flow.bytes for flow in values) / total,
            "received_per_second": received[src] / seconds,
            "distinct_sources": len(sources.get(src, ())),
        }
        if labeller is not None:
            seen = window.labels.get(src)
            row["label"] = seen.most_common(1)[0][0] if seen else BENIGN
        yield row


def write_csv(
    source: Path,
    target: Path,
    window_seconds: int,
    schedule: Schedule | None,
    all_hosts: bool = False,
) -> int:
    """Write the feature table of a capture and return its number of rows."""
    columns = [*METADATA, *FEATURES] + (["label"] if schedule else [])
    rows = 0
    with source.open("rb") as src, target.open("w", newline="", encoding="utf-8") as dst:
        writer = csv.DictWriter(dst, columns)
        writer.writeheader()
        labeller = schedule.marks if schedule else None
        for row in extract(read_packets(src), window_seconds, labeller, all_hosts):
            writer.writerow(row)
            rows += 1
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Turn a capture into a feature table (CSV)")
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("--window", type=int, default=30, help="window length in seconds")
    parser.add_argument("--schedule", type=Path, help="JSON of known scans, to add labels")
    parser.add_argument(
        "--all-hosts", action="store_true", help="keep public addresses that only receive"
    )
    args = parser.parse_args()
    if args.window <= 0:
        parser.error("--window must be positive")
    schedule = Schedule.load(args.schedule) if args.schedule else None
    rows = write_csv(args.source, args.target, args.window, schedule, args.all_hosts)
    print(f"{rows} rows written to {args.target}")


if __name__ == "__main__":
    main()
