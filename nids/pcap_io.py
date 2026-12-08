"""Pure-Python libpcap reader/writer and L2-L4 + TLS ClientHello packet parser."""

from __future__ import annotations

import hashlib
import logging
import math
import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .models import PacketRecord, TLSMetadata

logger = logging.getLogger(__name__)

# Maximum sanity limit for a single PCAP record (256 KiB, covers jumbo frames + TSO)
_MAX_RECORD_LEN = 262_144


@dataclass(slots=True)
class PcapParseStats:
    """Diagnostics collected while parsing a libpcap stream."""

    total_records: int = 0
    parsed_packets: int = 0
    malformed_packets: int = 0
    unsupported_packets: int = 0
    truncated_records: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "total_records": self.total_records,
            "parsed_packets": self.parsed_packets,
            "malformed_packets": self.malformed_packets,
            "unsupported_packets": self.unsupported_packets,
            "truncated_records": self.truncated_records,
            "warnings": list(self.warnings[:20]),
        }

# Standard libpcap magic numbers
_PCAP_MAGIC_LE_US = 0xA1B2C3D4
_PCAP_MAGIC_BE_US = 0xD4C3B2A1
_PCAP_MAGIC_LE_NS = 0xA1B23C4D
_PCAP_MAGIC_BE_NS = 0x4D3CB2A1

_GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


def parse_tls_record(payload: bytes) -> TLSMetadata | None:
    """Inspect TCP payload for TLS Record Layer (ClientHello or Application Data)."""
    if len(payload) < 5:
        return None
    content_type = payload[0]
    major, minor = payload[1], payload[2]
    if major != 0x03 or minor not in (0x00, 0x01, 0x02, 0x03, 0x04):
        return None
    record_len = struct.unpack("!H", payload[3:5])[0]
    if record_len == 0:
        return None

    version_map = {
        (3, 0): "SSLv3",
        (3, 1): "TLS 1.0",
        (3, 2): "TLS 1.1",
        (3, 3): "TLS 1.2/1.3",
        (3, 4): "TLS 1.3",
    }
    ver_str = version_map.get((major, minor), f"TLS {major}.{minor}")

    # 0x17 = Application Data (encrypted payload)
    if content_type == 0x17:
        return TLSMetadata(version=ver_str, is_application_data=True)

    # 0x16 = Handshake -> 0x01 = ClientHello
    if content_type != 0x16 or len(payload) < 9:
        return None
    if payload[5] != 0x01:
        return TLSMetadata(version=ver_str)

    try:
        offset = 9  # skip record hdr (5) + handshake type (1) + handshake len (3)
        if len(payload) < offset + 34:
            return TLSMetadata(version=ver_str)
        client_ver = struct.unpack("!H", payload[offset : offset + 2])[0]
        offset += 2 + 32  # version + 32-byte random

        if offset >= len(payload):
            return TLSMetadata(version=ver_str)
        sess_id_len = payload[offset]
        offset += 1 + sess_id_len

        if offset + 2 > len(payload):
            return TLSMetadata(version=ver_str)
        cipher_len = struct.unpack("!H", payload[offset : offset + 2])[0]
        offset += 2
        ciphers: list[int] = []
        end_ciphers = min(offset + cipher_len, len(payload))
        for pos in range(offset, end_ciphers - 1, 2):
            c = struct.unpack("!H", payload[pos : pos + 2])[0]
            if c not in _GREASE_VALUES:
                ciphers.append(c)
        offset += cipher_len

        if offset >= len(payload):
            return TLSMetadata(version=ver_str, cipher_count=len(ciphers))
        comp_len = payload[offset]
        if offset + 1 + comp_len > len(payload):
            return TLSMetadata(version=ver_str, cipher_count=len(ciphers))
        offset += 1 + comp_len

        sni = ""
        extensions: list[int] = []
        if offset + 2 <= len(payload):
            ext_total_len = struct.unpack("!H", payload[offset : offset + 2])[0]
            offset += 2
            ext_end = min(offset + ext_total_len, len(payload))
            while offset + 4 <= ext_end:
                ext_type, ext_len = struct.unpack("!HH", payload[offset : offset + 4])
                offset += 4
                if ext_type not in _GREASE_VALUES:
                    extensions.append(ext_type)
                if ext_type == 0x0000 and offset + 5 <= ext_end and ext_len >= 5:
                    # Server Name Indication extension
                    sni_list_len = struct.unpack("!H", payload[offset : offset + 2])[0]
                    if offset + 2 + sni_list_len <= ext_end and payload[offset + 2] == 0x00:
                        name_len = struct.unpack("!H", payload[offset + 3 : offset + 5])[0]
                        if offset + 5 + name_len <= ext_end:
                            sni = payload[offset + 5 : offset + 5 + name_len].decode("ascii", errors="ignore")
                offset += ext_len

        ja3_raw = (
            f"{client_ver},"
            f"{'-'.join(str(c) for c in ciphers)},"
            f"{'-'.join(str(e) for e in extensions)},"
            ","
        )
        ja3_hash = hashlib.md5(ja3_raw.encode("ascii")).hexdigest()
        return TLSMetadata(
            version=ver_str,
            sni=sni,
            ja3_hash=ja3_hash,
            cipher_count=len(ciphers),
            extension_count=len(extensions),
            is_application_data=False,
        )
    except (struct.error, IndexError):
        return TLSMetadata(version=ver_str)


def build_tls_client_hello(sni: str, ciphers: list[int] | None = None, extensions: list[int] | None = None) -> bytes:
    """Build a valid TLS ClientHello record for testing and encrypted scenario synthesis."""
    ciphers = ciphers or [0x1301, 0x1302, 0x1303, 0xC02F, 0xC02B]
    extensions = extensions or [0x0000, 0x000A, 0x000B, 0x000D, 0x002B]

    sni_bytes = sni.encode("ascii", errors="ignore")
    sni_ext_data = struct.pack("!HBH", len(sni_bytes) + 3, 0, len(sni_bytes)) + sni_bytes
    ext_buf = bytearray()
    for ext_id in extensions:
        if ext_id == 0x0000 and sni_bytes:
            ext_buf.extend(struct.pack("!HH", 0x0000, len(sni_ext_data)))
            ext_buf.extend(sni_ext_data)
        else:
            ext_buf.extend(struct.pack("!HH", ext_id, 2) + b"\x00\x01")

    cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    body = bytearray()
    body.extend(struct.pack("!H", 0x0303))  # TLS 1.2 legacy version
    body.extend(b"\xAB" * 32)  # Random
    body.append(0)  # Session ID length
    body.extend(struct.pack("!H", len(cipher_bytes)))
    body.extend(cipher_bytes)
    body.extend(b"\x01\x00")  # Compression null
    body.extend(struct.pack("!H", len(ext_buf)))
    body.extend(ext_buf)

    hs_header = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big")
    record_payload = hs_header + body
    return struct.pack("!BHH", 0x16, 0x0301, len(record_payload)) + record_payload


def parse_ethernet_frame(raw: bytes, timestamp: float) -> PacketRecord | None:
    """Decode an Ethernet II / IPv4 / (TCP|UDP|ICMP) raw frame into a PacketRecord.

    Returns None for unsupported link/network protocols (e.g. ARP, IPv6) or malformed headers.
    """
    if not math.isfinite(timestamp) or timestamp < 0:
        logger.warning("Invalid packet timestamp: %r", timestamp)
        return None
    if len(raw) < 34:
        return None
    eth_type = struct.unpack("!H", raw[12:14])[0]
    ip_offset = 14
    if eth_type in (0x8100, 0x88A8) and len(raw) >= 38:  # 802.1Q / QinQ VLAN tag
        eth_type = struct.unpack("!H", raw[16:18])[0]
        ip_offset = 18
    if eth_type != 0x0800:  # IPv4 only
        return None

    ver_ihl = raw[ip_offset]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(raw) < ip_offset + ihl:
        logger.debug("Malformed IPv4 IHL=%d in frame of %d bytes", ihl, len(raw))
        return None

    total_len = struct.unpack("!H", raw[ip_offset + 2 : ip_offset + 4])[0]
    if total_len >= ihl:
        ip_end = min(len(raw), ip_offset + total_len)
    else:
        # Handle TSO/GSO frames where IP total_len may be 0
        if total_len != 0:
            logger.debug("Malformed IPv4 total_len=%d < ihl=%d", total_len, ihl)
            return None
        ip_end = len(raw)

    proto_num = raw[ip_offset + 9]
    src_ip = socket.inet_ntoa(raw[ip_offset + 12 : ip_offset + 16])
    dst_ip = socket.inet_ntoa(raw[ip_offset + 16 : ip_offset + 20])
    l4_offset = ip_offset + ihl

    src_port = 0
    dst_port = 0
    tcp_flags = 0
    payload = b""
    protocol = "OTHER"

    if proto_num == 6:
        if ip_end < l4_offset + 20:
            logger.debug("Truncated TCP header (%d < %d)", ip_end, l4_offset + 20)
            return None
        protocol = "TCP"
        src_port, dst_port = struct.unpack("!HH", raw[l4_offset : l4_offset + 4])
        data_offset = ((raw[l4_offset + 12] >> 4) & 0x0F) * 4
        if data_offset < 20 or l4_offset + data_offset > ip_end:
            logger.debug("Invalid TCP data_offset=%d (ip_end=%d)", data_offset, ip_end)
            return None
        tcp_flags = raw[l4_offset + 13]
        payload = raw[l4_offset + data_offset : ip_end]
    elif proto_num == 17:
        if ip_end < l4_offset + 8:
            logger.debug("Truncated UDP header (%d < %d)", ip_end, l4_offset + 8)
            return None
        protocol = "UDP"
        src_port, dst_port, udp_len = struct.unpack("!HHH", raw[l4_offset : l4_offset + 6])
        udp_end = min(ip_end, l4_offset + udp_len) if udp_len >= 8 else ip_end
        payload = raw[l4_offset + 8 : udp_end]
    elif proto_num == 1:
        if ip_end < l4_offset + 4:
            logger.debug("Truncated ICMP header (%d < %d)", ip_end, l4_offset + 4)
            return None
        protocol = "ICMP"
        payload = raw[l4_offset + 4 : ip_end]

    tls_meta = parse_tls_record(payload) if protocol == "TCP" and payload else None
    is_encrypted = tls_meta is not None or dst_port in (443, 8443, 993, 995) or src_port in (443, 8443)

    return PacketRecord(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=max(total_len, ip_end - ip_offset),
        tcp_flags=tcp_flags,
        payload=payload,
        is_encrypted=is_encrypted,
        tls=tls_meta,
    )


def encode_ethernet_frame(pkt: PacketRecord) -> bytes:
    """Serialize a PacketRecord into an Ethernet II + IPv4 + L4 raw frame."""
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    payload = pkt.payload
    if pkt.protocol == "TCP":
        proto_num = 6
        l4_hdr = struct.pack(
            "!HHIIHHHH",
            pkt.src_port & 0xFFFF,
            pkt.dst_port & 0xFFFF,
            1000,
            0,
            (5 << 12) | (pkt.tcp_flags & 0x3F),
            65535,
            0,
            0,
        )
    elif pkt.protocol == "UDP":
        proto_num = 17
        l4_hdr = struct.pack(
            "!HHHH",
            pkt.src_port & 0xFFFF,
            pkt.dst_port & 0xFFFF,
            8 + len(payload),
            0,
        )
    elif pkt.protocol == "ICMP":
        proto_num = 1
        l4_hdr = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
    else:
        proto_num = 253
        l4_hdr = b""

    ip_total_len = 20 + len(l4_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        1,
        0,
        64,
        proto_num,
        0,
        socket.inet_aton(pkt.src_ip),
        socket.inet_aton(pkt.dst_ip),
    )
    return eth_hdr + ip_hdr + l4_hdr + payload


def read_pcap_bytes_with_stats(data: bytes) -> tuple[list[PacketRecord], PcapParseStats]:
    """Read packets from raw bytes of a standard .pcap file and return parse diagnostics."""
    if len(data) < 24:
        raise ValueError("Invalid PCAP file: header shorter than 24 bytes")

    magic = struct.unpack("<I", data[:4])[0]
    if magic == _PCAP_MAGIC_LE_US:
        endian, ts_div = "<", 1_000_000.0
    elif magic == _PCAP_MAGIC_BE_US:
        endian, ts_div = ">", 1_000_000.0
    elif magic == _PCAP_MAGIC_LE_NS:
        endian, ts_div = "<", 1_000_000_000.0
    elif magic == _PCAP_MAGIC_BE_NS:
        endian, ts_div = ">", 1_000_000_000.0
    else:
        raise ValueError(f"Unsupported PCAP magic number: 0x{magic:08x}")

    _, _, _, _, _, _, link_type = struct.unpack(f"{endian}IHHIIII", data[:24])
    if link_type != 1:
        raise ValueError(f"Unsupported PCAP link-layer type {link_type}; only Ethernet (1) is supported")

    stats = PcapParseStats()
    packets: list[PacketRecord] = []
    offset = 24
    while offset + 16 <= len(data):
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[offset : offset + 16])
        offset += 16
        stats.total_records += 1
        if incl_len > _MAX_RECORD_LEN:
            stats.malformed_packets += 1
            stats.warnings.append(f"Record #{stats.total_records}: oversized incl_len={incl_len}")
            logger.warning("Aborting PCAP parse at record %d: incl_len=%d exceeds limit", stats.total_records, incl_len)
            break
        if offset + incl_len > len(data):
            stats.truncated_records += 1
            stats.warnings.append(f"Record #{stats.total_records}: truncated at EOF (needed {incl_len} bytes)")
            break
        raw_frame = data[offset : offset + incl_len]
        offset += incl_len

        if incl_len < orig_len and orig_len > 0:
            stats.truncated_records += 1

        # Quick EtherType check to distinguish unsupported L2/L3 from malformed IPv4/L4
        if len(raw_frame) >= 14:
            eth_type = struct.unpack("!H", raw_frame[12:14])[0]
            if eth_type in (0x8100, 0x88A8) and len(raw_frame) >= 18:
                eth_type = struct.unpack("!H", raw_frame[16:18])[0]
            if eth_type != 0x0800:
                stats.unsupported_packets += 1
                continue

        pkt = parse_ethernet_frame(raw_frame, ts_sec + ts_sub / ts_div)
        if pkt is not None:
            packets.append(pkt)
            stats.parsed_packets += 1
        else:
            stats.malformed_packets += 1

    return packets, stats


def read_pcap_bytes(data: bytes) -> list[PacketRecord]:
    """Read packets from raw bytes of a standard .pcap file."""
    packets, _ = read_pcap_bytes_with_stats(data)
    return packets


def read_pcap_file(path: str | Path) -> list[PacketRecord]:
    """Load and parse a .pcap file from disk."""
    return read_pcap_bytes(Path(path).read_bytes())


def write_pcap_file(path: str | Path, packets: Iterable[PacketRecord]) -> Path:
    """Serialize PacketRecords to a standard Ethernet libpcap file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    buf = bytearray(struct.pack("<IHHIIII", _PCAP_MAGIC_LE_US, 2, 4, 0, 0, 65535, 1))
    for pkt in packets:
        frame = encode_ethernet_frame(pkt)
        ts_sec = int(pkt.timestamp)
        ts_usec = int((pkt.timestamp - ts_sec) * 1_000_000)
        buf.extend(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
        buf.extend(frame)
    out_path.write_bytes(bytes(buf))
    return out_path
