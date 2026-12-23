"""Cut a time window out of a large capture, keeping only the packet headers."""

import argparse
from datetime import datetime
from pathlib import Path

from .pcap import PcapWriter, read_packets


def trim(source: Path, target: Path, start: datetime, end: datetime, snaplen: int = 128) -> int:
    """Copy the packets in [start, end) to target and return how many were kept.

    The whole file is read, because packets may be slightly out of order.
    """
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("start and end need a UTC offset, e.g. 2017-07-07T13:50:00-03:00")
    if source.resolve() == target.resolve():
        raise ValueError("source and target must be different files")
    start_ns, end_ns = (int(t.timestamp()) * 1_000_000_000 for t in (start, end))
    kept = 0
    writer = None
    with source.open("rb") as src, target.open("wb") as dst:
        for packet in read_packets(src):
            if writer is None:
                writer = PcapWriter(dst, packet.linktype, snaplen)
            if start_ns <= packet.ts_ns < end_ns:
                writer.write(packet)
                kept += 1
    return kept


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("--start", type=datetime.fromisoformat, required=True)
    parser.add_argument("--end", type=datetime.fromisoformat, required=True)
    parser.add_argument("--snaplen", type=int, default=128, help="bytes kept per packet")
    args = parser.parse_args()
    try:
        kept = trim(args.source, args.target, args.start, args.end, args.snaplen)
    except ValueError as error:
        parser.error(str(error))
    print(f"{kept} packets written to {args.target}")


if __name__ == "__main__":
    main()
