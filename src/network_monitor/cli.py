
import argparse
import json
import math
import sys

from network_monitor.alerts import detect_high_packet_sources
from network_monitor.analyzer import CaptureError, analyze_pcap
from network_monitor.traffic_rules import (
    detect_packet_bursts,
    detect_port_scans,
)


def _positive_finite_float(value: str) -> float:
    """argparse type for time windows: finite and greater than zero.

    float() happily parses "nan" and "inf"; both must be rejected
    here so they can never reach a detection rule or the JSON report.
    """
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid number: {value!r}"
        ) from None
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError(
            "must be a finite number greater than 0"
        )
    return number


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze a PCAP file and detect unusual packet activity."
    )
    parser.add_argument(
        "pcap_file",
        help="Path to the PCAP or PCAPNG file to analyze",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=100,
        help="Whole-capture packet-count alert threshold (default: 100)",
    )
    parser.add_argument(
        "--window-seconds",
        type=_positive_finite_float,
        default=10.0,
        help="Rolling time-window duration in seconds (default: 10)",
    )
    parser.add_argument(
        "--burst-threshold",
        type=int,
        default=20,
        help="Packets from one source needed for a burst alert (default: 20)",
    )
    parser.add_argument(
        "--port-scan-window-seconds",
        type=_positive_finite_float,
        default=60.0,
        help=(
            "Rolling window for port-scan detection in seconds "
            "(default: 60)"
        ),
    )
    parser.add_argument(
        "--port-scan-threshold",
        type=int,
        default=15,
        help=(
            "Distinct destination ports from one source to one "
            "destination needed for a port-scan alert (default: 15)"
        ),
    )
    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if args.burst_threshold < 1:
        parser.error("--burst-threshold must be at least 1")
    if args.port_scan_threshold < 2:
        parser.error("--port-scan-threshold must be at least 2")

    try:
        results = analyze_pcap(args.pcap_file)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except CaptureError as exc:
        print(f"Error reading capture: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error reading capture: {exc}", file=sys.stderr)
        return 1

    results["alerts"] = detect_high_packet_sources(
        results["source_packet_counts"],
        threshold=args.threshold,
    )
    results["burst_alerts"] = detect_packet_bursts(
        results["timestamped_sources"],
        window_seconds=args.window_seconds,
        threshold=args.burst_threshold,
    )
    results["port_scan_alerts"] = detect_port_scans(
        results["connection_attempts"],
        window_seconds=args.port_scan_window_seconds,
        threshold=args.port_scan_threshold,
    )

    # Internal fields are used for detection but omitted from the report.
    results.pop("source_packet_counts", None)
    results.pop("timestamped_sources", None)
    results.pop("connection_attempts", None)

    # allow_nan=False is a last line of defence: the report must
    # always be valid JSON.
    print(json.dumps(results, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
