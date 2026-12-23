import struct
from ipaddress import ip_address

import pytest

from ml_ids.features import FEATURES, METADATA, extract
from ml_ids.pcap import Packet, PcapWriter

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


def write_scan(path, truncated=False):
    with path.open("wb") as stream:
        out = PcapWriter(stream, linktype=101)
        for port in range(1, 1001):
            out.write(tcp(port / 100, SCANNER, 50000, SERVER, port, SYN))
        if truncated:
            stream.write(b"\0" * 7)


def test_t0_is_aligned():
    assert T0 % (60 * SEC) == 0


def test_closed_port_scan():
    packets = []
    for port in range(1, 101):
        packets.append(tcp(port / 10, SCANNER, 50000, SERVER, port, SYN))
        packets.append(tcp(port / 10, SERVER, port, SCANNER, 50000, RST_ACK))
    row = by_source(extract(packets, 60))[SCANNER]
    assert row["distinct_ports"] == row["max_ports_per_host"] == 100
    assert row["distinct_hosts"] == 1
    assert row["flows_per_second"] == pytest.approx(100 / 60)
    assert (row["unanswered_ratio"], row["reset_ratio"], row["odd_start_ratio"]) == (0, 1, 0)
    assert (row["packets_per_flow"], row["bytes_per_flow"]) == (2, 120)


def test_filtered_scan_with_odd_flags():
    packets = [tcp(1, SCANNER, 50000, SERVER, port, XMAS) for port in range(1, 11)]
    row = by_source(extract(packets))[SCANNER]
    assert (row["unanswered_ratio"], row["odd_start_ratio"]) == (1, 1)


def test_server_answering_clients_does_not_look_like_a_scanner():
    packets = []
    for port in range(40000, 40050):
        packets.append(tcp(1, CLIENT, port, SERVER, 443, SYN))
        packets.append(tcp(2, SERVER, 443, CLIENT, port, SYN_ACK))
    rows = by_source(extract(packets))
    assert rows[CLIENT]["distinct_ports"] == 1
    assert rows[SERVER]["distinct_ports"] == rows[SERVER]["flows_per_second"] == 0


def test_many_sources_hitting_one_server():
    attackers = [f"10.0.1.{i}" for i in range(1, 101)]
    packets = [tcp(1, ip, port, SERVER, 80, SYN) for ip in attackers for port in (1000, 1001, 1002)]
    rows = by_source(extract(packets, 60))
    assert rows[SERVER]["received_per_second"] == 5  # 300 connections in 60 s
    assert rows[SERVER]["distinct_sources"] == 100
    assert rows[attackers[0]]["flows_per_second"] == 3 / 60
    assert rows[attackers[0]]["received_per_second"] == 0


def test_syn_ack_without_its_syn_is_credited_to_the_client():
    rows = by_source(extract([tcp(1, SERVER, 443, CLIENT, 40000, SYN_ACK)]))
    assert rows[CLIENT]["flows_per_second"] > 0
    assert rows[CLIENT]["odd_start_ratio"] == 0
    assert rows[SERVER]["received_per_second"] > 0


def test_flow_direction_survives_a_window_change():
    packets = [
        tcp(1, CLIENT, 40000, SERVER, 443, SYN),
        tcp(70, SERVER, 443, CLIENT, 40000, ACK),
        tcp(71, CLIENT, 40000, SERVER, 443, ACK),
    ]
    rows = [row for row in extract(packets, 60) if row["src"] == CLIENT]
    assert [(r["src"], r["odd_start_ratio"]) for r in rows] == [(CLIENT, 0), (CLIENT, 0)]


def test_slightly_late_packets_stay_in_their_window():
    packets = [
        tcp(59, CLIENT, 1000, SERVER, 1, SYN),
        tcp(62, CLIENT, 1000, SERVER, 2, SYN),
        tcp(59.5, CLIENT, 1000, SERVER, 3, SYN),
    ]
    rows = [row for row in extract(packets, 60) if row["src"] == CLIENT]
    assert [row["distinct_ports"] for row in rows] == [2, 1]


def test_labels_mark_only_the_scanner():
    packets = [
        tcp(1, SCANNER, 50000, SERVER, 1, SYN),
        tcp(2, CLIENT, 40000, SERVER, 443, SYN),
    ]
    rows = extract(packets, labeller=lambda ts, src, dst: [(src, "sS")] if src == SCANNER else [])
    assert {src: row["label"] for src, row in by_source(rows).items()} == {
        SCANNER: "sS",
        CLIENT: "benign",
        SERVER: "benign",
    }


def test_addresses_are_not_features():
    row = next(extract([tcp(1, CLIENT, 1000, SERVER, 1, SYN)]))
    assert set(row) == set(METADATA) | set(FEATURES)
    assert not set(METADATA) & set(FEATURES)


def test_public_addresses_that_only_receive_are_left_out():
    website, attacker = "8.8.8.8", "1.1.1.1"
    packets = [
        tcp(1, CLIENT, 40000, website, 443, SYN),
        tcp(2, attacker, 50000, SERVER, 22, SYN),
    ]
    assert set(by_source(extract(packets))) == {CLIENT, SERVER, attacker}
    assert set(by_source(extract(packets, all_hosts=True))) == {CLIENT, SERVER, attacker, website}
