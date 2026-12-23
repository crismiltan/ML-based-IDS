"""Streaming reader (pcap and pcapng) and pcap writer, with constant memory use."""

import re
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, NamedTuple

_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_NS = 1_000_000_000
_CAPTURE_NAME = re.compile(r"\.pcap(ng|\d+)?$")  # tcpdump -C adds a number


class Packet(NamedTuple):
    ts_ns: int  # Unix time in nanoseconds
    orig_len: int  # length on the wire, even if the capture was truncated
    linktype: int
    data: bytes


def newest_capture(folder: Path) -> Path | None:
    """Find the capture that was written last in a folder or its subfolders."""
    captures = [path for path in folder.rglob("*.pcap*") if _CAPTURE_NAME.search(path.name)]
    return max(captures, key=lambda path: path.stat().st_mtime, default=None)


def read_packets(stream: BinaryIO) -> Iterator[Packet]:
    """Yield the packets of a pcap or pcapng stream.

    A file cut off in the middle of a packet ends the iteration normally.
    """
    magic = stream.read(4)
    if magic in _PCAP_MAGIC:
        return _read_pcap(stream, *_PCAP_MAGIC[magic])
    if magic == _PCAPNG_MAGIC:
        return _read_pcapng(stream)
    raise ValueError("Not a pcap or pcapng file")


def _read_pcap(stream: BinaryIO, endian: str, frac_to_ns: int) -> Iterator[Packet]:
    header = stream.read(20)
    if len(header) < 20:
        return
    linktype = struct.unpack(endian + "I", header[16:])[0] & 0xFFFF
    record = struct.Struct(endian + "IIII")
    while len(raw := stream.read(16)) == 16:
        sec, frac, caplen, orig_len = record.unpack(raw)
        data = stream.read(caplen)
        if len(data) < caplen:
            return
        yield Packet(sec * _NS + frac * frac_to_ns, orig_len, linktype, data)


def _read_pcapng(stream: BinaryIO) -> Iterator[Packet]:
    endian = "<"
    interfaces: list[tuple[int, int, int]] = []  # linktype, ticks per second, offset
    raw_type = _PCAPNG_MAGIC
    while len(raw_type) == 4:
        raw_len = stream.read(4)
        if len(raw_len) < 4:
            return
        prefix = b""
        if raw_type == _PCAPNG_MAGIC:
            prefix = stream.read(4)
            endian = "<" if prefix == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        block_type = struct.unpack(endian + "I", raw_type)[0]
        length = struct.unpack(endian + "I", raw_len)[0]
        if length < 12 + len(prefix) or length % 4:
            raise ValueError(f"Corrupt pcapng block length: {length}")
        body = stream.read(length - 8 - len(prefix))
        if len(body) < length - 8 - len(prefix):
            return
        body = body[:-4]  # trailing copy of the block length

        if block_type == 1:
            linktype = struct.unpack_from(endian + "H", body)[0]
            interfaces.append((linktype, *_interface_clock(body[8:], endian)))
        elif block_type == 6:
            iface, high, low, caplen, orig_len = struct.unpack_from(endian + "IIIII", body)
            linktype, ticks, offset = interfaces[iface]
            ts_ns = ((high << 32) | low) * _NS // ticks + offset * _NS
            yield Packet(ts_ns, orig_len, linktype, body[20 : 20 + caplen])
        raw_type = stream.read(4)


def _interface_clock(options: bytes, endian: str) -> tuple[int, int]:
    """Return (ticks per second, offset in seconds) from the interface options."""
    ticks, offset, pos = 1_000_000, 0, 0
    while pos + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, pos)
        value = options[pos + 4 : pos + 4 + length]
        if code == 0:
            break
        if code == 9:
            ticks = 2 ** (value[0] & 0x7F) if value[0] & 0x80 else 10 ** value[0]
        elif code == 14:
            offset = struct.unpack(endian + "q", value)[0]
        pos += 4 + length + (-length % 4)
    return ticks, offset


class PcapWriter:
    """Write a nanosecond-resolution pcap, keeping the original packet lengths."""

    def __init__(self, stream: BinaryIO, linktype: int, snaplen: int = 262_144):
        self._stream = stream
        self._linktype = linktype
        self._snaplen = snaplen
        stream.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, snaplen, linktype))

    def write(self, packet: Packet) -> None:
        if packet.linktype != self._linktype:
            raise ValueError("A pcap file cannot mix link types")
        data = packet.data[: self._snaplen]
        sec, nsec = divmod(packet.ts_ns, _NS)
        self._stream.write(struct.pack("<IIII", sec, nsec, len(data), packet.orig_len))
        self._stream.write(data)
