
import math
from collections import Counter, defaultdict
from collections.abc import Iterable


def _validate_window(window_seconds: float) -> None:
    # NaN fails every comparison, so check finiteness explicitly;
    # otherwise a NaN window would silently disable the rule and
    # leak into the JSON report.
    if not math.isfinite(window_seconds) or window_seconds <= 0:
        raise ValueError("window_seconds must be a finite number greater than 0")


def detect_packet_bursts(
    timestamped_sources: Iterable[tuple[float, str]],
    *,
    window_seconds: float = 10.0,
    threshold: int = 20,
) -> list[dict]:
    """Flag source IPs meeting the packet threshold in a time window.

    Each input item is a (timestamp, source_ip) pair.
    Windows are rolling: packets are counted within the preceding
    window_seconds, including packets exactly on the window boundary.
    """
    _validate_window(window_seconds)
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    packets_by_source = defaultdict(list)

    for timestamp, source_ip in timestamped_sources:
        packets_by_source[source_ip].append(float(timestamp))

    alerts = []

    for source_ip, timestamps in sorted(packets_by_source.items()):
        timestamps.sort()
        left = 0
        peak_count = 0
        peak_end = None

        for right, end_time in enumerate(timestamps):
            while end_time - timestamps[left] > window_seconds:
                left += 1

            count = right - left + 1
            if count > peak_count:
                peak_count = count
                peak_end = end_time

        if peak_count >= threshold:
            alerts.append(
                {
                    "type": "PACKET_BURST",
                    "source_ip": source_ip,
                    "packet_count": peak_count,
                    "window_seconds": window_seconds,
                    "threshold": threshold,
                    "window_end": peak_end,
                    "severity": "medium",
                    "reason": (
                        f"Source sent {peak_count} packets within "
                        f"{window_seconds:g} seconds, meeting or exceeding "
                        f"the threshold of {threshold}."
                    ),
                }
            )

    return alerts


# Cap the port list stored in an alert so a scan of thousands of
# ports does not produce a huge report. The full count is always
# reported in distinct_port_count.
_MAX_REPORTED_PORTS = 20


def detect_port_scans(
    connection_attempts: Iterable[tuple[float, str, str, int]],
    *,
    window_seconds: float = 60.0,
    threshold: int = 15,
) -> list[dict]:
    """Flag sources probing many distinct ports on one destination.

    Each input item is a (timestamp, source_ip, destination_ip,
    destination_port) tuple for one TCP connection attempt (a SYN
    without ACK). For each source/destination pair, a rolling window
    tracks how many distinct destination ports were attempted; an
    alert fires when that count reaches the threshold. Repeated
    attempts to the same port count once, so a busy client talking
    to one service does not look like a scan.
    """
    _validate_window(window_seconds)
    if threshold < 2:
        raise ValueError("threshold must be at least 2")

    attempts_by_pair = defaultdict(list)
    for timestamp, source_ip, destination_ip, destination_port in (
        connection_attempts
    ):
        attempts_by_pair[(source_ip, destination_ip)].append(
            (float(timestamp), int(destination_port))
        )

    alerts = []

    for (source_ip, destination_ip), attempts in sorted(
        attempts_by_pair.items()
    ):
        attempts.sort()
        port_counts = Counter()
        left = 0
        best = None  # (distinct_ports, first_seen, last_seen, ports, count)

        for right, (end_time, port) in enumerate(attempts):
            port_counts[port] += 1
            while end_time - attempts[left][0] > window_seconds:
                old_port = attempts[left][1]
                port_counts[old_port] -= 1
                if port_counts[old_port] == 0:
                    del port_counts[old_port]
                left += 1

            distinct = len(port_counts)
            if best is None or distinct > best[0]:
                best = (
                    distinct,
                    attempts[left][0],
                    end_time,
                    sorted(port_counts),
                    right - left + 1,
                )

        if best is not None and best[0] >= threshold:
            distinct, first_seen, last_seen, ports, attempt_count = best
            alerts.append(
                {
                    "type": "PORT_SCAN",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "distinct_port_count": distinct,
                    "destination_ports": ports[:_MAX_REPORTED_PORTS],
                    "ports_truncated": distinct > _MAX_REPORTED_PORTS,
                    "attempt_count": attempt_count,
                    "window_seconds": window_seconds,
                    "threshold": threshold,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "severity": "medium",
                    "reason": (
                        f"Source attempted TCP connections to {distinct} "
                        f"distinct ports on {destination_ip} within "
                        f"{window_seconds:g} seconds, meeting or "
                        f"exceeding the threshold of {threshold}."
                    ),
                }
            )

    return alerts
