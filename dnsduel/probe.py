"""Send queries to resolvers over UDP, in parallel."""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import List, Optional, Sequence

from . import dns


@dataclass(frozen=True)
class Resolver:
    name: str
    host: str
    port: int = 53


@dataclass
class Attempt:
    resolver: Resolver
    domain: str
    status: str  # ok, nodata, nxdomain, servfail, other, timeout, error
    ms: Optional[float] = None
    addresses: Sequence[str] = ()


def query_once(resolver: Resolver, domain: str, timeout: float) -> Attempt:
    wanted = dns.normalize_name(domain)  # the reply carries the punycode form
    packet = dns.build_query(wanted)
    qid = int.from_bytes(packet[:2], "big")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((resolver.host, resolver.port))
        start = time.monotonic()
        deadline = start + timeout
        sock.send(packet)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return Attempt(resolver, domain, "timeout")
            sock.settimeout(left)
            try:
                data = sock.recv(4096)
            except socket.timeout:
                return Attempt(resolver, domain, "timeout")
            ms = (time.monotonic() - start) * 1000
            try:
                reply = dns.parse_response(data)
            except dns.DNSError:
                continue  # garbage: keep waiting for a proper reply
            if reply.qid != qid:
                continue  # stale or spoofed reply for another query
            if reply.question.lower().rstrip(".") != wanted:
                continue  # reply to a question we did not ask
            if reply.rcode == dns.RCODE_NXDOMAIN:
                status = "nxdomain"
            elif reply.rcode == dns.RCODE_SERVFAIL:
                status = "servfail"
            elif reply.rcode == dns.RCODE_NOERROR:
                status = "ok" if reply.addresses else "nodata"
            else:
                status = "other"
            return Attempt(resolver, domain, status, ms, tuple(reply.addresses))
    except OSError:
        return Attempt(resolver, domain, "error")
    finally:
        sock.close()


def run_probes(resolvers: Sequence[Resolver], domains: Sequence[str],
               tries: int, timeout: float, workers: int = 32) -> List[Attempt]:
    jobs = [(r, d) for r in resolvers for d in domains for _ in range(tries)]
    if not jobs:
        return []
    with ThreadPoolExecutor(max_workers=min(workers, len(jobs))) as pool:
        return list(pool.map(lambda job: query_once(job[0], job[1], timeout), jobs))
