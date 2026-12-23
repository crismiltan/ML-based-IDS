import struct
from ipaddress import ip_address

import pytest

from ml_ids.features import FEATURES, METADATA, extract
from ml_ids.pcap import Packet

SEC = 1_000_000_000
T0 = 1_499_000_040 * SEC  # start of a 60 s window
SYN, SYN_ACK, RST_ACK, ACK, XMAS = 0x02, 0x12, 0x14, 0x10, 0x29
CLIENT, SERVER, SCANNER = "10.0.0.1", "10.0.0.2", "10.0.0.9"


def tcp(second, src, sport, dst, dport, flags, size=60):
    segment = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 1024, 0, 0)
    head = struct.pack(">BBHHHBBH", 0x45, 0, 40, 0, 0, 64, 6, 0)
    data = head + ip_address(src).packed + ip_address(dst).packed + segment
    return Packet(T0 + int(second * SEC), size, 101, data)


def by_source(rows):
    return {row["src"]: row for row in rows}


def test_t0_is_aligned():
    assert T0 % (60 * SEC) == 0


def test_closed_port_scan():
    packets = []
    for port in range(1, 101):
        packets.append(tcp(port / 10, SCANNER, 50000, SERVER, port, SYN))
        packets.append(tcp(port / 10, SERVER, port, SCANNER, 50000, RST_ACK))
    [row] = extract(packets, 60)
    assert row["src"] == SCANNER
    assert row["distinct_ports"] == row["max_ports_per_host"] == 100
    assert row["distinct_hosts"] == 1
    assert row["flows_per_second"] == pytest.approx(100 / 60)
    assert (row["unanswered_ratio"], row["reset_ratio"], row["odd_start_ratio"]) == (0, 1, 0)
    assert (row["packets_per_flow"], row["bytes_per_flow"]) == (2, 120)


def test_filtered_scan_with_odd_flags():
    [row] = extract(tcp(1, SCANNER, 50000, SERVER, port, XMAS) for port in range(1, 11))
    assert (row["unanswered_ratio"], row["odd_start_ratio"]) == (1, 1)


def test_server_answering_clients_gets_no_row():
    packets = []
    for port in range(40000, 40050):
        packets.append(tcp(1, CLIENT, port, SERVER, 443, SYN))
        packets.append(tcp(2, SERVER, 443, CLIENT, port, SYN_ACK))
    rows = by_source(extract(packets))
    assert set(rows) == {CLIENT}
    assert rows[CLIENT]["distinct_ports"] == 1


def test_syn_ack_without_its_syn_is_credited_to_the_client():
    [row] = extract([tcp(1, SERVER, 443, CLIENT, 40000, SYN_ACK)])
    assert (row["src"], row["odd_start_ratio"]) == (CLIENT, 0)


def test_flow_direction_survives_a_window_change():
    packets = [
        tcp(1, CLIENT, 40000, SERVER, 443, SYN),
        tcp(70, SERVER, 443, CLIENT, 40000, ACK),
        tcp(71, CLIENT, 40000, SERVER, 443, ACK),
    ]
    rows = list(extract(packets, 60))
    assert [(r["src"], r["odd_start_ratio"]) for r in rows] == [(CLIENT, 0), (CLIENT, 0)]


def test_slightly_late_packets_stay_in_their_window():
    packets = [
        tcp(59, CLIENT, 1000, SERVER, 1, SYN),
        tcp(62, CLIENT, 1000, SERVER, 2, SYN),
        tcp(59.5, CLIENT, 1000, SERVER, 3, SYN),
    ]
    assert [row["distinct_ports"] for row in extract(packets, 60)] == [2, 1]


def test_labels_mark_only_the_scanner():
    packets = [
        tcp(1, SCANNER, 50000, SERVER, 1, SYN),
        tcp(2, CLIENT, 40000, SERVER, 443, SYN),
    ]
    rows = extract(packets, labeller=lambda ts, src, dst: "sS" if src == SCANNER else "benign")
    assert {src: row["label"] for src, row in by_source(rows).items()} == {
        SCANNER: "sS",
        CLIENT: "benign",
    }


def test_addresses_are_not_features():
    [row] = extract([tcp(1, CLIENT, 1000, SERVER, 1, SYN)])
    assert set(row) == set(METADATA) | set(FEATURES)
    assert not set(METADATA) & set(FEATURES)
