
import pytest
from scapy.all import Ether, IP, TCP, Raw, wrpcap, wrpcapng

from network_monitor.analyzer import CaptureError, analyze_pcap
from network_monitor.cli import main


def _valid_pcap_bytes(tmp_path) -> bytes:
    packets = [
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=40000 + index, dport=443, flags="S")
        / Raw(b"x" * 50)
        for index in range(3)
    ]
    for index, packet in enumerate(packets):
        packet.time = 1_700_000_000.0 + index
    path = tmp_path / "valid.pcap"
    wrpcap(str(path), packets)
    return path.read_bytes()


def _write(tmp_path, name, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_empty_file_is_rejected(tmp_path):
    path = _write(tmp_path, "empty.pcap", b"")

    with pytest.raises(CaptureError, match="empty"):
        analyze_pcap(path)


def test_non_capture_file_is_rejected(tmp_path):
    path = _write(tmp_path, "notes.pcap", b"this is not a capture\n" * 20)

    with pytest.raises(CaptureError, match="not a PCAP or PCAPNG"):
        analyze_pcap(path)


def test_truncated_global_header_is_rejected(tmp_path):
    data = _valid_pcap_bytes(tmp_path)
    path = _write(tmp_path, "truncated.pcap", data[:10])

    with pytest.raises(CaptureError, match="truncated"):
        analyze_pcap(path)


def test_truncated_packet_data_is_rejected(tmp_path):
    data = _valid_pcap_bytes(tmp_path)
    path = _write(tmp_path, "truncated.pcap", data[:-20])

    with pytest.raises(CaptureError, match="truncated"):
        analyze_pcap(path)


def test_truncated_record_header_is_rejected(tmp_path):
    data = _valid_pcap_bytes(tmp_path)
    # Keep the global header plus half of the first record header.
    path = _write(tmp_path, "truncated.pcap", data[:24 + 8])

    with pytest.raises(CaptureError, match="truncated"):
        analyze_pcap(path)


def test_directory_path_is_rejected(tmp_path):
    with pytest.raises(CaptureError, match="not a file"):
        analyze_pcap(tmp_path)


def test_valid_pcapng_is_accepted(tmp_path):
    packets = [
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=40000, dport=443, flags="S")
    ]
    packets[0].time = 1_700_000_000.0
    path = tmp_path / "valid.pcapng"
    wrpcapng(str(path), packets)

    result = analyze_pcap(path)

    assert result["total_packets"] == 1
    assert result["protocol_counts"] == {"TCP": 1}


def test_truncated_pcapng_is_rejected(tmp_path):
    packets = [
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=40000, dport=443, flags="S")
    ]
    packets[0].time = 1_700_000_000.0
    valid = tmp_path / "valid.pcapng"
    wrpcapng(str(valid), packets)
    data = valid.read_bytes()
    path = _write(tmp_path, "truncated.pcapng", data[:-10])

    with pytest.raises(CaptureError, match="truncated|corrupt"):
        analyze_pcap(path)


@pytest.mark.parametrize(
    "name,data",
    [
        ("empty.pcap", b""),
        ("text.pcap", b"not a capture at all" * 10),
    ],
)
def test_cli_malformed_file_exits_cleanly(
    tmp_path, monkeypatch, capsys, name, data
):
    path = _write(tmp_path, name, data)
    monkeypatch.setattr("sys.argv", ["network-monitor", str(path)])

    exit_code = main()
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "Error" in captured.err
    assert "Traceback" not in captured.err


def test_cli_truncated_file_exits_cleanly(tmp_path, monkeypatch, capsys):
    data = _valid_pcap_bytes(tmp_path)
    path = _write(tmp_path, "truncated.pcap", data[:-20])
    monkeypatch.setattr("sys.argv", ["network-monitor", str(path)])

    exit_code = main()
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "truncated" in captured.err
    assert "Traceback" not in captured.err


def test_cli_missing_file_exits_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["network-monitor", str(tmp_path / "missing.pcap")],
    )

    exit_code = main()
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "not found" in captured.err
    assert "Traceback" not in captured.err


@pytest.mark.parametrize(
    "flag,value",
    [
        ("--window-seconds", "nan"),
        ("--window-seconds", "inf"),
        ("--window-seconds", "-inf"),
        ("--window-seconds", "0"),
        ("--window-seconds", "-5"),
        ("--port-scan-window-seconds", "nan"),
        ("--port-scan-window-seconds", "inf"),
        ("--port-scan-window-seconds", "0"),
        ("--threshold", "0"),
        ("--burst-threshold", "0"),
        ("--port-scan-threshold", "1"),
    ],
)
def test_cli_invalid_numeric_arguments_are_rejected(
    tmp_path, monkeypatch, capsys, flag, value
):
    data = _valid_pcap_bytes(tmp_path)
    path = _write(tmp_path, "valid.pcap", data)
    monkeypatch.setattr(
        "sys.argv",
        ["network-monitor", str(path), flag, value],
    )

    # argparse exits with code 2 and a usage error, no traceback and
    # no JSON containing NaN/Infinity.
    with pytest.raises(SystemExit) as excinfo:
        main()

    captured = capsys.readouterr()
    assert excinfo.value.code == 2
    assert "Traceback" not in captured.err
    assert "NaN" not in captured.out
    assert "Infinity" not in captured.out
