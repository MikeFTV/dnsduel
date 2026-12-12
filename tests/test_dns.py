import struct

import pytest

from dnsduel import dns


def test_build_query_layout():
    pkt = dns.build_query("example.com", qid=0xABCD)
    assert pkt[:2] == b"\xab\xcd"
    assert struct.unpack("!HHHHHH", pkt[:12]) == (0xABCD, 0x0100, 1, 0, 0, 0)
    assert pkt[12:] == b"\x07example\x03com\x00\x00\x01\x00\x01"


def test_build_query_trailing_dot_and_bad_label():
    assert dns.build_query("a.b.", qid=1) == dns.build_query("a.b", qid=1)
    with pytest.raises(dns.DNSError):
        dns.build_query("a..b")
    with pytest.raises(dns.DNSError):
        dns.build_query("x" * 64 + ".com")


def _reply(rcode=0, answers=b"", an=0):
    q = b"\x03www\x07example\x03com\x00\x00\x01\x00\x01"
    return struct.pack("!HHHHHH", 7, 0x8180 | rcode, 1, an, 0, 0) + q + answers


def test_parse_a_record_with_compression_pointer():
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
    r = dns.parse_response(_reply(answers=rr, an=1))
    assert r.qid == 7 and r.rcode == 0
    assert r.question == "www.example.com"
    assert r.addresses == ["93.184.216.34"]
    assert r.answers[0].name == "www.example.com" and r.answers[0].ttl == 300


def test_parse_cname_then_a_with_nested_pointers():
    # CNAME target "edge.example.com" ends with a pointer to "example.com" (offset 16)
    target = b"\x04edge\xc0\x10"
    cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(target)) + target
    # the A record is owned by the CNAME target, itself a pointer into the previous record
    a_off = 12 + len(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01") + 12
    a = bytes([0xC0 | (a_off >> 8), a_off & 0xFF]) + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
    r = dns.parse_response(_reply(answers=cname + a, an=2))
    assert r.answers[0].data == "edge.example.com"
    assert r.answers[1].name == "edge.example.com"
    assert r.addresses == ["1.2.3.4"]


def test_nxdomain_and_servfail_rcodes():
    assert dns.parse_response(_reply(rcode=3)).rcode == dns.RCODE_NXDOMAIN
    assert dns.parse_response(_reply(rcode=2)).rcode == dns.RCODE_SERVFAIL


def test_pointer_loop_is_rejected():
    loop = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    with pytest.raises(dns.DNSError):
        dns.parse_response(loop)


@pytest.mark.parametrize("data", [b"", b"\x00" * 5, _reply(an=1)[:-1],
                                  _reply(an=1) + b"", _reply()[:20]])
def test_malformed_packets_raise(data):
    with pytest.raises(dns.DNSError):
        dns.parse_response(data)


def test_query_packet_is_not_a_response():
    with pytest.raises(dns.DNSError):
        dns.parse_response(dns.build_query("example.com"))
