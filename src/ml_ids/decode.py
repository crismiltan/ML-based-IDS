"""Decode the link, IP and transport headers that the detector needs."""

import struct
from functools import lru_cache
from ipaddress import ip_address
from typing import NamedTuple

TCP, UDP = 6, 17
_ETHERNET, _RAW_IP = 1, 101
_IPV4, _IPV6, _VLANS = 0x0800, 0x86DD, (0x8100, 0x88A8)


class Headers(NamedTuple):
    src: str
    dst: str
    proto: int
    sport: int | None  # None if the protocol has no ports, or they were cut off
    dport: int | None
    tcp_flags: int | None


@lru_cache(maxsize=65_536)
def _text(address: bytes) -> str:
    return str(ip_address(address))


def decode(linktype: int, data: bytes) -> Headers | None:
    """Return the headers of an IP packet, or None if it is not a readable one."""
    if linktype == _ETHERNET:
        offset = 12
        while (kind := int.from_bytes(data[offset : offset + 2], "big")) in _VLANS:
            offset += 4
        offset += 2
        if kind not in (_IPV4, _IPV6):
            return None
    elif linktype == _RAW_IP:
        offset = 0
    else:
        raise ValueError(f"Unsupported link type: {linktype}")

    if len(data) <= offset:
        return None
    version = data[offset] >> 4
    if version == 4 and len(data) >= offset + 20:
        proto = data[offset + 9]
        src, dst = data[offset + 12 : offset + 16], data[offset + 16 : offset + 20]
        first_fragment = not int.from_bytes(data[offset + 6 : offset + 8], "big") & 0x1FFF
        offset += (data[offset] & 0x0F) * 4
    elif version == 6 and len(data) >= offset + 40:
        proto = data[offset + 6]  # extension headers are not followed
        src, dst = data[offset + 8 : offset + 24], data[offset + 24 : offset + 40]
        first_fragment = True
        offset += 40
    else:
        return None

    sport = dport = flags = None
    if proto in (TCP, UDP) and first_fragment and len(data) >= offset + 4:
        sport, dport = struct.unpack_from(">HH", data, offset)
        if proto == TCP and len(data) >= offset + 14:
            flags = data[offset + 13]
    return Headers(_text(src), _text(dst), proto, sport, dport, flags)
