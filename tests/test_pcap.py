import io
import struct
from datetime import datetime, timezone

import pytest

from ml_ids.pcap import Packet, PcapWriter, read_packets
from ml_ids.trim import trim

SEC = 1_000_000_000


def pcap_bytes(packets, **kwargs):
    stream = io.BytesIO()
    writer = PcapWriter(stream, linktype=1, **kwargs)
    for packet in packets:
        writer.write(packet)
    return stream.getvalue()


def block(endian, kind, body):
    body += b"\0" * (-len(body) % 4)
    length = struct.pack(endian + "I", len(body) + 12)
    return struct.pack(endian + "I", kind) + length + body + length


def pcapng_bytes(endian, tsresol, ticks, data):
    header = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    option = struct.pack(endian + "HHB3x", 9, 1, tsresol) + struct.pack(endian + "HH", 0, 0)
    interface = struct.pack(endian + "HHI", 1, 0, 0) + option
    packet = struct.pack(endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), 1500)
    return (
        block(endian, 0x0A0D0D0A, header)
        + block(endian, 1, interface)
        + block(endian, 5, b"\0" * 12)  # statistics block, must be skipped
        + block(endian, 6, packet + data)
    )


def test_truncation_keeps_original_length_and_timestamp():
    packet = Packet(1_499_000_000 * SEC + 123_456_789, 1500, 1, b"x" * 200)
    [read] = read_packets(io.BytesIO(pcap_bytes([packet], snaplen=64)))
    assert read == packet._replace(data=b"x" * 64)


@pytest.mark.parametrize("endian", ["<", ">"])
def test_microsecond_pcap(endian):
    raw = struct.pack(endian + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    raw += struct.pack(endian + "IIII", 10, 5, 3, 3) + b"abc"
    assert list(read_packets(io.BytesIO(raw))) == [Packet(10 * SEC + 5_000, 3, 1, b"abc")]


@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("tsresol, per_second", [(6, 10**6), (9, 10**9), (0x8A, 2**10)])
def test_pcapng(endian, tsresol, per_second):
    seconds = 1_499_000_000
    raw = pcapng_bytes(endian, tsresol, seconds * per_second, b"hello")
    assert list(read_packets(io.BytesIO(raw))) == [Packet(seconds * SEC, 1500, 1, b"hello")]


def test_incomplete_last_packet_is_ignored():
    packets = [Packet(i * SEC, 10, 1, b"y" * 10) for i in range(3)]
    raw = pcap_bytes(packets)[:-4]
    assert list(read_packets(io.BytesIO(raw))) == packets[:2]


def test_other_files_are_rejected():
    with pytest.raises(ValueError):
        read_packets(io.BytesIO(b"PK\x03\x04 not a capture"))


def test_trim_keeps_out_of_order_packets_and_excludes_end(tmp_path):
    source, target = tmp_path / "in.pcap", tmp_path / "out.pcap"
    source.write_bytes(pcap_bytes([Packet(t * SEC, 5, 1, b"abcde") for t in (9, 10, 20, 15, 19)]))
    start, end = (datetime.fromtimestamp(t, timezone.utc) for t in (10, 20))
    assert trim(source, target, start, end) == 3
    with target.open("rb") as stream:
        assert [p.ts_ns // SEC for p in read_packets(stream)] == [10, 15, 19]


def test_trim_needs_a_utc_offset(tmp_path):
    with pytest.raises(ValueError):
        trim(tmp_path / "a", tmp_path / "b", datetime(2017, 7, 7), datetime(2017, 7, 8))
