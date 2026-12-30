
import json

import pytest
from scapy.all import Ether, IP, TCP, wrpcap

from network_monitor.analyzer import analyze_pcap
from network_monitor.cli import main
from network_monitor.traffic_rules import detect_port_scans

SOURCE = "192.0.2.10"
DESTINATION = "198.51.100.20"


def attempts(ports, start=100.0, step=1.0, source=SOURCE, destination=DESTINATION):
    return [
        (start + index * step, source, destination, port)
        for index, port in enumerate(ports)
    ]


def test_detects_scan_of_many_distinct_ports():
    alerts = detect_port_scans(
        attempts(range(1000, 1020)),
        window_seconds=60,
        threshold=15,
    )

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["type"] == "PORT_SCAN"
    assert alert["source_ip"] == SOURCE
    assert alert["destination_ip"] == DESTINATION
    assert alert["distinct_port_count"] == 20
    assert alert["destination_ports"] == list(range(1000, 1020))
    assert alert["ports_truncated"] is False
    assert alert["attempt_count"] == 20
    assert alert["window_seconds"] == 60
    assert alert["threshold"] == 15
    assert alert["first_seen"] == 100.0
    assert alert["last_seen"] == 119.0
    assert alert["severity"] == "medium"


def test_port_list_is_capped_but_count_is_exact():
    alerts = detect_port_scans(
        attempts(range(2000, 2050), step=0.1),
        window_seconds=60,
        threshold=15,
    )

    assert alerts[0]["distinct_port_count"] == 50
    assert len(alerts[0]["destination_ports"]) == 20
    assert alerts[0]["ports_truncated"] is True


def test_repeated_attempts_to_one_port_do_not_alert():
    # A busy client reconnecting to one service is not a scan.
    alerts = detect_port_scans(
        attempts([443] * 100, step=0.1),
        window_seconds=60,
        threshold=15,
    )

    assert alerts == []


def test_few_distinct_ports_do_not_alert():
    alerts = detect_port_scans(
        attempts([22, 80, 443, 8080, 8443]),
        window_seconds=60,
        threshold=15,
    )

    assert alerts == []


def test_scan_spread_beyond_window_does_not_alert():
    # 20 ports, but one attempt every 10 seconds: no 60-second
    # window ever contains 15 distinct ports.
    alerts = detect_port_scans(
        attempts(range(1000, 1020), step=10.0),
        window_seconds=60,
        threshold=15,
    )

    assert alerts == []


def test_each_destination_is_evaluated_separately():
    # 10 ports on each of two destinations is below the threshold
    # for both, even though the source touched 20 ports in total.
    data = attempts(range(1000, 1010), destination="198.51.100.20")
    data += attempts(range(2000, 2010), destination="198.51.100.21")

    alerts = detect_port_scans(data, window_seconds=60, threshold=15)

    assert alerts == []


def test_window_boundary_is_inclusive():
    # First attempt at t=0, fifteenth distinct port exactly at t=60.
    data = attempts(range(1000, 1014), start=0.0, step=1.0)
    data.append((60.0, SOURCE, DESTINATION, 1014))

    alerts = detect_port_scans(data, window_seconds=60, threshold=15)

    assert len(alerts) == 1
    assert alerts[0]["distinct_port_count"] == 15


@pytest.mark.parametrize("window", [0, -1, float("nan"), float("inf")])
def test_invalid_window_is_rejected(window):
    with pytest.raises(ValueError):
        detect_port_scans([], window_seconds=window, threshold=15)


def test_threshold_below_two_is_rejected():
    with pytest.raises(ValueError):
        detect_port_scans([], window_seconds=60, threshold=1)


def _syn_packets(ports, flags="S", start=1_700_000_000.0):
    packets = [
        Ether()
        / IP(src=SOURCE, dst=DESTINATION)
        / TCP(sport=40000 + index, dport=port, flags=flags)
        for index, port in enumerate(ports)
    ]
    for index, packet in enumerate(packets):
        packet.time = start + index
    return packets


def test_analyzer_collects_only_syn_attempts(tmp_path):
    packets = _syn_packets([22, 80, 443])
    # A SYN-ACK reply and an ACK of an established connection must
    # not be counted as connection attempts.
    reply = (
        Ether()
        / IP(src=DESTINATION, dst=SOURCE)
        / TCP(sport=443, dport=40000, flags="SA")
    )
    reply.time = 1_700_000_010.0
    established = (
        Ether()
        / IP(src=SOURCE, dst=DESTINATION)
        / TCP(sport=40000, dport=443, flags="A")
    )
    established.time = 1_700_000_011.0
    packets += [reply, established]

    pcap_path = tmp_path / "attempts.pcap"
    wrpcap(str(pcap_path), packets)

    result = analyze_pcap(pcap_path)

    assert [attempt[3] for attempt in result["connection_attempts"]] == [
        22,
        80,
        443,
    ]


def test_cli_reports_port_scan(tmp_path, monkeypatch, capsys):
    pcap_path = tmp_path / "scan.pcap"
    wrpcap(str(pcap_path), _syn_packets(range(1000, 1020)))

    monkeypatch.setattr(
        "sys.argv",
        ["network-monitor", str(pcap_path)],
    )

    exit_code = main()
    output = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert len(output["port_scan_alerts"]) == 1
    assert output["port_scan_alerts"][0]["distinct_port_count"] == 20
    # Internal detection fields stay out of the report.
    assert "connection_attempts" not in output


def test_cli_port_scan_threshold_is_configurable(
    tmp_path, monkeypatch, capsys
):
    pcap_path = tmp_path / "scan.pcap"
    wrpcap(str(pcap_path), _syn_packets(range(1000, 1020)))

    monkeypatch.setattr(
        "sys.argv",
        [
            "network-monitor",
            str(pcap_path),
            "--port-scan-threshold",
            "25",
        ],
    )

    exit_code = main()
    output = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert output["port_scan_alerts"] == []
