"""Minimal DNS wire format: build an A query, parse the reply by hand."""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

TYPE_A = 1
TYPE_CNAME = 5
CLASS_IN = 1

RCODE_NOERROR = 0
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3

_MAX_POINTER_JUMPS = 32


class DNSError(ValueError):
    """The packet is malformed."""


def normalize_name(name: str) -> str:
    """Return ``name`` as lowercase ASCII (punycode) without a trailing dot."""
    try:
        return name.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise DNSError("bad label in %r" % name)


def build_query(name: str, qtype: int = TYPE_A, qid: Optional[int] = None) -> bytes:
    """Return a standard recursive query packet for ``name``."""
    if qid is None:
        qid = random.randrange(0x10000)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = b""
    for label in name.rstrip(".").split("."):
        try:
            raw = label.encode("idna") if label else b""
        except UnicodeError:
            raw = b""
        if not raw or len(raw) > 63:
            raise DNSError("bad label in %r" % name)
        question += bytes([len(raw)]) + raw
    question += b"\x00"
    if len(question) > 255:
        raise DNSError("name too long")
    return header + question + struct.pack("!HH", qtype, CLASS_IN)


def read_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Read a possibly compressed name. Return (name, offset after it)."""
    labels: List[str] = []
    end: Optional[int] = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise DNSError("name runs past the end of the packet")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DNSError("truncated compression pointer")
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > _MAX_POINTER_JUMPS:
                raise DNSError("compression pointer loop")
            offset = ((length & 0x3F) << 8) | data[offset + 1]
        elif length & 0xC0:
            raise DNSError("reserved label type")
        elif length == 0:
            if end is None:
                end = offset + 1
            return ".".join(labels), end
        else:
            start = offset + 1
            if start + length > len(data):
                raise DNSError("label runs past the end of the packet")
            labels.append(data[start:start + length].decode("ascii", "replace"))
            offset = start + length


@dataclass
class Record:
    name: str
    rtype: int
    ttl: int
    data: str  # dotted quad for A, target name for CNAME, hex otherwise


@dataclass
class Response:
    qid: int
    rcode: int
    flags: int
    question: str
    answers: List[Record] = field(default_factory=list)

    @property
    def addresses(self) -> List[str]:
        return [r.data for r in self.answers if r.rtype == TYPE_A]


def parse_response(data: bytes) -> Response:
    """Parse a DNS reply. Raise DNSError if it is malformed."""
    if len(data) < 12:
        raise DNSError("packet shorter than a DNS header")
    qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if not flags & 0x8000:
        raise DNSError("not a response")
    offset = 12
    question = ""
    for _ in range(qd):
        question, offset = read_name(data, offset)
        offset += 4
        if offset > len(data):
            raise DNSError("truncated question")
    answers: List[Record] = []
    for _ in range(an):
        name, offset = read_name(data, offset)
        if offset + 10 > len(data):
            raise DNSError("truncated record header")
        rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            raise DNSError("truncated record data")
        rdata = data[offset:offset + rdlen]
        if rtype == TYPE_A:
            if rdlen != 4:
                raise DNSError("A record is not 4 bytes")
            text = ".".join(str(b) for b in rdata)
        elif rtype == TYPE_CNAME:
            text, _ = read_name(data, offset)
        else:
            text = rdata.hex()
        answers.append(Record(name, rtype, ttl, text))
        offset += rdlen
    return Response(qid, flags & 0x000F, flags, question, answers)
