
from scapy.all import IP, TCP, UDP, Ether, wrpcap

from network_monitor.analyzer import analyze_pcap

from scapy.all import IP, IPv6, TCP, UDP, Ether, Raw, wrpcap

def test_analyze_pcap_counts_protocols_and_ips(tmp_path):
    packets = [
        Ether() / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=443),
        Ether() / IP(src="192.168.1.10", dst="192.168.1.30")
        / UDP(sport=53000, dport=53),
        Ether() / IP(src="192.168.1.20", dst="192.168.1.10")
        / TCP(sport=443, dport=12345),
    ]

    pcap_path = tmp_path / "synthetic.pcap"
    wrpcap(str(pcap_path), packets)

    result = analyze_pcap(pcap_path)

    assert result["total_packets"] == 3
    assert result["protocol_counts"] == {"TCP": 2, "UDP": 1}
    assert result["unique_source_ips"] == 2
    assert result["unique_destination_ips"] == 3
    assert result["top_source_ips"][0] == ("192.168.1.10", 2)


def test_analyze_pcap_missing_file_raises_error(tmp_path):
    missing_path = tmp_path / "missing.pcap"

    try:
        analyze_pcap(missing_path)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Expected FileNotFoundError")

def test_analyze_empty_pcap(tmp_path):
    pcap_path = tmp_path / "empty.pcap"
    wrpcap(str(pcap_path), [])

    result = analyze_pcap(pcap_path)

    assert result["total_packets"] == 0
    assert result["protocol_counts"] == {}
    assert result["unique_source_ips"] == 0
    assert result["unique_destination_ips"] == 0
    assert result["top_source_ips"] == []


def test_analyze_ipv6_packet(tmp_path):
    packets = [
        Ether()
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=12345, dport=443)
    ]

    pcap_path = tmp_path / "ipv6.pcap"
    wrpcap(str(pcap_path), packets)

    result = analyze_pcap(pcap_path)

    assert result["total_packets"] == 1
    assert result["protocol_counts"] == {"TCP": 1}
    assert result["unique_source_ips"] == 1
    assert result["unique_destination_ips"] == 1
    assert result["top_source_ips"] == [("2001:db8::1", 1)]


def test_analyze_packet_without_ip(tmp_path):
    packets = [Ether() / Raw(load=b"sample ethernet payload")]

    pcap_path = tmp_path / "non_ip.pcap"
    wrpcap(str(pcap_path), packets)

    result = analyze_pcap(pcap_path)

    assert result["total_packets"] == 1
    assert result["protocol_counts"] == {"OTHER": 1}
    assert result["unique_source_ips"] == 0
    assert result["unique_destination_ips"] == 0


def test_analyzer_includes_packet_timestamps(tmp_path):
    packets = [
        Ether() / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=443),
        Ether() / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12346, dport=443),
    ]

    # Set deterministic capture timestamps.
    packets[0].time = 100.0
    packets[1].time = 102.0

    pcap_path = tmp_path / "timestamped.pcap"
    wrpcap(str(pcap_path), packets)

    result = analyze_pcap(pcap_path)

    assert result["timestamped_sources"] == [
        (100.0, "192.168.1.10"),
        (102.0, "192.168.1.10"),
    ]


def test_analyze_icmpv6_packet_is_classified_as_icmpv6(tmp_path):
    from scapy.layers.inet6 import ICMPv6EchoRequest

    packets = [
        Ether()
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / ICMPv6EchoRequest()
    ]

    pcap_path = tmp_path / "icmpv6.pcap"
    wrpcap(str(pcap_path), packets)

    result = analyze_pcap(pcap_path)

    assert result["protocol_counts"] == {"ICMPv6": 1}


def test_streaming_result_matches_whole_file_read(tmp_path):
    # The streaming reader must report exactly what reading the
    # whole capture at once would: same totals, protocols, and IPs.
    from collections import Counter

    from scapy.all import ICMP, rdpcap

    packets = []
    for index in range(50):
        packets.append(
            Ether()
            / IP(src=f"192.0.2.{index % 5}", dst="198.51.100.20")
            / TCP(sport=40000 + index, dport=443, flags="S")
        )
    for index in range(30):
        packets.append(
            Ether()
            / IP(src="192.0.2.99", dst="198.51.100.53")
            / UDP(sport=53000 + index, dport=53)
        )
    for index in range(10):
        packets.append(
            Ether()
            / IP(src="192.0.2.50", dst="198.51.100.1")
            / ICMP()
        )
    for index, packet in enumerate(packets):
        packet.time = 1_700_000_000.0 + index

    pcap_path = tmp_path / "mixed.pcap"
    wrpcap(str(pcap_path), packets)

    result = analyze_pcap(pcap_path)

    whole_file = rdpcap(str(pcap_path))
    expected_sources = Counter(
        packet[IP].src for packet in whole_file if IP in packet
    )

    assert result["total_packets"] == len(whole_file) == 90
    assert result["protocol_counts"] == {"ICMP": 10, "TCP": 50, "UDP": 30}
    assert result["source_packet_counts"] == dict(
        sorted(expected_sources.items())
    )
    assert len(result["timestamped_sources"]) == 90
    assert len(result["connection_attempts"]) == 50
