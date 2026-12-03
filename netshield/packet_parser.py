"""Manual 12-byte DNS wire-header unpacking, validation, hex dump, and RR inspection.

Maps to DCCN Lab Experiment 8 (Error Detection & Framing) and Experiment 17 (Sockets).
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from typing import Any

from dnslib import QTYPE, RCODE, CLASS, DNSError, DNSRecord

DNS_HEADER_SIZE = 12

RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

OPCODE_NAMES: dict[int, str] = {
    0: "QUERY",
    1: "IQUERY",
    2: "STATUS",
    4: "NOTIFY",
    5: "UPDATE",
}


@dataclass
class DNSHeaderFields:
    """Decoded fields from the fixed 12-byte RFC 1035 DNS header."""

    transaction_id: int
    transaction_id_hex: str
    flags_raw: int
    qr: int
    opcode: int
    opcode_name: str
    aa: int
    tc: int
    rd: int
    ra: int
    z: int
    rcode: int
    rcode_name: str
    qdcount: int
    ancount: int
    nscount: int
    arcount: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id_hex,
            "transaction_id_int": self.transaction_id,
            "flags_raw": f"0x{self.flags_raw:04x}",
            "qr": self.qr,
            "opcode": self.opcode,
            "opcode_name": self.opcode_name,
            "aa": self.aa,
            "tc": self.tc,
            "rd": self.rd,
            "ra": self.ra,
            "z": self.z,
            "rcode": self.rcode,
            "rcode_name": self.rcode_name,
            "qdcount": self.qdcount,
            "ancount": self.ancount,
            "nscount": self.nscount,
            "arcount": self.arcount,
        }


@dataclass
class ParsedDNSPacket:
    """Result of manual header inspection + dnslib full packet parsing."""

    is_valid: bool
    error: str | None = None
    header: DNSHeaderFields | None = None
    qname: str = ""
    qtype: str = "UNKNOWN"
    qclass: str = "IN"
    answers: list[dict[str, Any]] = field(default_factory=list)
    raw_hex: str = ""
    byte_length: int = 0
    crc32: str = ""
    record: DNSRecord | None = None


def format_hex_dump(raw_data: bytes, bytes_per_line: int = 16) -> str:
    """Format raw packet bytes as an offset + hex + ASCII Wireshark-style dump."""
    if not raw_data:
        return ""
    lines: list[str] = []
    for offset in range(0, len(raw_data), bytes_per_line):
        chunk = raw_data[offset : offset + bytes_per_line]
        hex_parts = [f"{b:02x}" for b in chunk]
        left = " ".join(hex_parts[:8])
        right = " ".join(hex_parts[8:])
        hex_col = f"{left:<23}  {right:<23}".rstrip()
        ascii_col = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_col:<48}  |{ascii_col}|")
    return "\n".join(lines)


def unpack_dns_header(raw_data: bytes) -> DNSHeaderFields:
    """Manually unpack the 12-byte DNS header using struct.unpack('!HHHHHH', ...)."""
    if len(raw_data) < DNS_HEADER_SIZE:
        raise ValueError(
            f"Truncated DNS header: expected >= {DNS_HEADER_SIZE} bytes, got {len(raw_data)}"
        )

    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!HHHHHH", raw_data[:DNS_HEADER_SIZE]
    )

    qr = (flags >> 15) & 0x1
    opcode = (flags >> 11) & 0xF
    aa = (flags >> 10) & 0x1
    tc = (flags >> 9) & 0x1
    rd = (flags >> 8) & 0x1
    ra = (flags >> 7) & 0x1
    z = (flags >> 4) & 0x7
    rcode = flags & 0xF

    return DNSHeaderFields(
        transaction_id=tx_id,
        transaction_id_hex=f"0x{tx_id:04x}",
        flags_raw=flags,
        qr=qr,
        opcode=opcode,
        opcode_name=OPCODE_NAMES.get(opcode, f"OP({opcode})"),
        aa=aa,
        tc=tc,
        rd=rd,
        ra=ra,
        z=z,
        rcode=rcode,
        rcode_name=RCODE_NAMES.get(rcode, str(RCODE.get(rcode, rcode))),
        qdcount=qdcount,
        ancount=ancount,
        nscount=nscount,
        arcount=arcount,
    )


def _validate_question_wire_bounds(raw_data: bytes, qdcount: int) -> str | None:
    """Validate QNAME label lengths and bounds inside the DNS question section."""
    if qdcount == 0:
        return "Malformed DNS query: QDCOUNT is 0"
    if qdcount > 32:
        return f"Suspicious QDCOUNT={qdcount}"

    offset = DNS_HEADER_SIZE
    data_len = len(raw_data)

    for _ in range(qdcount):
        labels_seen = 0
        while True:
            if offset >= data_len:
                return "Truncated QNAME in question section"
            length = raw_data[offset]
            if length == 0:
                offset += 1
                break
            # Compression pointer (11xxxxxx)
            if (length & 0xC0) == 0xC0:
                if offset + 1 >= data_len:
                    return "Truncated DNS compression pointer"
                ptr = ((length & 0x3F) << 8) | raw_data[offset + 1]
                if ptr >= data_len or ptr < DNS_HEADER_SIZE:
                    return f"Out-of-bounds compression pointer ({ptr})"
                # Let dnslib perform deep pointer expansion after basic bounds check.
                return None
            if (length & 0xC0) != 0:
                return f"Invalid DNS label length prefix 0x{length:02x}"
            if length > 63:
                return f"DNS label exceeds 63 bytes ({length})"
            offset += 1 + length
            labels_seen += 1
            if offset > data_len:
                return "DNS label extends past packet boundary"
            if labels_seen > 127:
                return "Too many DNS labels"

        # QTYPE (2 bytes) + QCLASS (2 bytes)
        if offset + 4 > data_len:
            return "Truncated QTYPE/QCLASS fields"
        offset += 4

    return None


def parse_dns_packet(raw_data: bytes, expect_query: bool = True) -> ParsedDNSPacket:
    """Validate frame length, unpack 12-byte header with struct, and parse RRs via dnslib."""
    raw_hex = format_hex_dump(raw_data)
    byte_length = len(raw_data)
    crc32 = f"0x{zlib.crc32(raw_data) & 0xFFFFFFFF:08x}"

    if byte_length < DNS_HEADER_SIZE:
        return ParsedDNSPacket(
            is_valid=False,
            error=f"Packet too short ({byte_length} bytes < 12-byte DNS header)",
            raw_hex=raw_hex,
            byte_length=byte_length,
            crc32=crc32,
        )

    if byte_length > 65535:
        return ParsedDNSPacket(
            is_valid=False,
            error=f"Packet exceeds max DNS frame size ({byte_length} bytes)",
            raw_hex=raw_hex,
            byte_length=byte_length,
            crc32=crc32,
        )

    try:
        header = unpack_dns_header(raw_data)
    except (struct.error, ValueError) as exc:
        return ParsedDNSPacket(
            is_valid=False,
            error=str(exc),
            raw_hex=raw_hex,
            byte_length=byte_length,
            crc32=crc32,
        )

    if expect_query:
        if header.qr != 0:
            return ParsedDNSPacket(
                is_valid=False,
                error="Expected DNS query (QR=0), received response (QR=1)",
                header=header,
                raw_hex=raw_hex,
                byte_length=byte_length,
                crc32=crc32,
            )
        bounds_err = _validate_question_wire_bounds(raw_data, header.qdcount)
        if bounds_err:
            return ParsedDNSPacket(
                is_valid=False,
                error=bounds_err,
                header=header,
                raw_hex=raw_hex,
                byte_length=byte_length,
                crc32=crc32,
            )

    try:
        record = DNSRecord.parse(raw_data)
    except (DNSError, IndexError, struct.error, ValueError) as exc:
        return ParsedDNSPacket(
            is_valid=False,
            error=f"dnslib parse failure: {exc}",
            header=header,
            raw_hex=raw_hex,
            byte_length=byte_length,
            crc32=crc32,
        )

    if expect_query and not record.questions:
        return ParsedDNSPacket(
            is_valid=False,
            error="DNS query contains no Question records",
            header=header,
            raw_hex=raw_hex,
            byte_length=byte_length,
            crc32=crc32,
        )

    qname = ""
    qtype = "UNKNOWN"
    qclass = "IN"
    if record.questions:
        q = record.questions[0]
        qname = str(q.qname).rstrip(".").lower()
        qtype = str(QTYPE.get(q.qtype, q.qtype))
        qclass = str(CLASS.get(q.qclass, q.qclass))

    answers = [
        {
            "name": str(rr.rname).rstrip("."),
            "rtype": str(QTYPE.get(rr.rtype, rr.rtype)),
            "ttl": int(rr.ttl),
            "rdata": str(rr.rdata).rstrip("."),
        }
        for rr in record.rr
    ]

    return ParsedDNSPacket(
        is_valid=True,
        header=header,
        qname=qname,
        qtype=qtype,
        qclass=qclass,
        answers=answers,
        raw_hex=raw_hex,
        byte_length=byte_length,
        crc32=crc32,
        record=record,
    )
