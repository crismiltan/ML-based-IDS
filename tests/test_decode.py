import struct
from ipaddress import ip_address

import pytest

from ml_ids.decode import TCP, UDP, Headers, decode

A, B = "10.0.0.1", "10.0.0.2"
SYN = struct.pack(">HHIIBBHHH", 40000, 22, 0, 0, 0x50, 0x02, 1024, 0, 0)


def ipv4(proto, payload, fragment=0, options=b""):
    ihl = 5 + len(options) // 4
    head = struct.pack(">BBHHHBBH", 0x40 | ihl, 0, 20 + len(options) + len(payload), 0, fragment, 64, proto, 0)
    return head + ip_address(A).packed + ip_address(B).packed + options + payload


def ethernet(kind, payload, vlan=b""):
    return b"\0" * 12 + vlan + struct.pack(">H", kind) + payload


@pytest.mark.parametrize("options", [b"", b"\1" * 8])
@pytest.mark.parametrize("vlan", [b"", b"\x81\x00\x00\x05"])
def test_tcp_syn(options, vlan):
    frame = ethernet(0x0800, ipv4(TCP, SYN, options=options), vlan)
    assert decode(1, frame) == Headers(A, B, TCP, 40000, 22, 0x02)


def test_udp_over_ipv6():
    packet = struct.pack(">IHBB", 0x60000000, 8, UDP, 64)
    packet += ip_address("fe80::1").packed + ip_address("fe80::2").packed
    packet += struct.pack(">HHHH", 5353, 53, 8, 0)
    assert decode(101, packet) == Headers("fe80::1", "fe80::2", UDP, 5353, 53, None)


def test_later_fragments_have_no_ports():
    assert decode(101, ipv4(UDP, b"\xff" * 16, fragment=100)) == Headers(A, B, UDP, None, None, None)


def test_icmp_has_no_ports():
    assert decode(101, ipv4(1, b"\x08\0\0\0")) == Headers(A, B, 1, None, None, None)


@pytest.mark.parametrize("frame", [b"", b"\0" * 10, ethernet(0x0806, b"\0" * 28), ethernet(0x0800, b"\x45")])
def test_unreadable_or_not_ip(frame):
    assert decode(1, frame) is None
