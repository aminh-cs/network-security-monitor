import struct
from collections import Counter
from pathlib import Path

from scapy.all import ICMP, IP, TCP, UDP, IPv6, PcapReader

# Magic numbers at the start of a capture file. The byte order of the
# magic tells us the byte order of the fields that follow it.
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",  # little-endian, microsecond timestamps
    b"\xa1\xb2\xc3\xd4": ">",  # big-endian, microsecond timestamps
    b"\x4d\x3c\xb2\xa1": "<",  # little-endian, nanosecond timestamps
    b"\xa1\xb2\x3c\x4d": ">",  # big-endian, nanosecond timestamps
}
_PCAPNG_SECTION_HEADER = b"\x0a\x0d\x0d\x0a"
_GZIP_MAGIC = b"\x1f\x8b"


class CaptureError(Exception):
    """Raised when a capture file is empty, corrupt, or truncated."""


def _validate_pcap_structure(handle, file_size: int, endian: str) -> None:
    if file_size < 24:
        raise CaptureError("truncated PCAP file: incomplete global header")

    offset = 24
    while offset < file_size:
        if file_size - offset < 16:
            raise CaptureError(
                "truncated PCAP file: incomplete packet record header"
            )
        handle.seek(offset + 8)
        (captured_length,) = struct.unpack(endian + "I", handle.read(4))
        offset += 16
        if captured_length > file_size - offset:
            raise CaptureError(
                "truncated PCAP file: packet data ends before its "
                "recorded length"
            )
        offset += captured_length


def _validate_pcapng_structure(handle, file_size: int) -> None:
    offset = 0
    endian = None
    while offset < file_size:
        if file_size - offset < 12:
            raise CaptureError("truncated PCAPNG file: incomplete block")
        handle.seek(offset)
        block_type = handle.read(4)
        if block_type == _PCAPNG_SECTION_HEADER:
            handle.seek(offset + 8)
            byte_order_magic = handle.read(4)
            if byte_order_magic == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            elif byte_order_magic == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            else:
                raise CaptureError(
                    "corrupt PCAPNG file: bad byte-order magic in "
                    "section header"
                )
        elif endian is None:
            raise CaptureError(
                "corrupt PCAPNG file: first block is not a section header"
            )

        handle.seek(offset + 4)
        (total_length,) = struct.unpack(endian + "I", handle.read(4))
        if total_length < 12 or total_length % 4 != 0:
            raise CaptureError("corrupt PCAPNG file: invalid block length")
        if total_length > file_size - offset:
            raise CaptureError(
                "truncated PCAPNG file: block ends before its "
                "recorded length"
            )
        handle.seek(offset + total_length - 4)
        (trailing_length,) = struct.unpack(endian + "I", handle.read(4))
        if trailing_length != total_length:
            raise CaptureError(
                "corrupt PCAPNG file: block length fields do not match"
            )
        offset += total_length


def _validate_capture_structure(path: Path) -> None:
    """Check record/block lengths before handing the file to Scapy.

    Scapy silently stops at a truncated record, which would turn a
    damaged capture into a plausible-looking partial report. Walking
    the lengths first (with seeks, so nothing is loaded into memory)
    lets us reject truncated or corrupt files with a clear error.
    Gzip-compressed captures skip this check; Scapy decompresses them
    while reading.
    """
    file_size = path.stat().st_size
    if file_size == 0:
        raise CaptureError(f"capture file is empty: {path}")

    with path.open("rb") as handle:
        magic = handle.read(4)
        if magic in _PCAP_MAGICS:
            _validate_pcap_structure(handle, file_size, _PCAP_MAGICS[magic])
        elif magic == _PCAPNG_SECTION_HEADER:
            _validate_pcapng_structure(handle, file_size)
        elif magic[:2] == _GZIP_MAGIC:
            return
        else:
            raise CaptureError(f"not a PCAP or PCAPNG capture file: {path}")


def _protocol_name(packet) -> str:
    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if ICMP in packet:
        return "ICMP"
    if any(layer.__name__.startswith("ICMPv6") for layer in packet.layers()):
        return "ICMPv6"
    return "OTHER"


def analyze_pcap(file_path: str | Path) -> dict:
    """Analyze a PCAP file and return basic network statistics.

    Packets are streamed one at a time with PcapReader, so the whole
    capture is never loaded into memory. Only counters and the small
    per-packet tuples the detection rules need are kept.
    """
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {path}")
    if not path.is_file():
        raise CaptureError(f"capture path is not a file: {path}")

    _validate_capture_structure(path)

    protocol_counts = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    timestamped_sources = []
    connection_attempts = []
    total_packets = 0

    try:
        with PcapReader(str(path)) as reader:
            for packet in reader:
                total_packets += 1
                protocol_counts[_protocol_name(packet)] += 1

                if IP in packet:
                    source_ip = packet[IP].src
                    destination_ip = packet[IP].dst
                elif IPv6 in packet:
                    source_ip = packet[IPv6].src
                    destination_ip = packet[IPv6].dst
                else:
                    continue

                source_ips[source_ip] += 1
                destination_ips[destination_ip] += 1
                timestamp = float(packet.time)
                timestamped_sources.append((timestamp, source_ip))

                # A TCP SYN without ACK is a connection attempt. SYN-ACK
                # replies and later packets of a connection are not.
                if TCP in packet:
                    flags = packet[TCP].flags
                    if flags.S and not flags.A:
                        connection_attempts.append(
                            (
                                timestamp,
                                source_ip,
                                destination_ip,
                                int(packet[TCP].dport),
                            )
                        )
    except CaptureError:
        raise
    except Exception as exc:
        raise CaptureError(
            f"could not read capture file {path}: {exc}"
        ) from exc

    return {
        "file": path.name,
        "total_packets": total_packets,
        "protocol_counts": dict(sorted(protocol_counts.items())),
        "unique_source_ips": len(source_ips),
        "unique_destination_ips": len(destination_ips),
        "top_source_ips": source_ips.most_common(5),
        "source_packet_counts": dict(sorted(source_ips.items())),
        "timestamped_sources": timestamped_sources,
        "connection_attempts": connection_attempts,
    }
