"""Turn raw attempts into per-resolver statistics and suspicious answers."""

from __future__ import annotations

import ipaddress
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set

from .probe import Attempt, Resolver

REPLIED = ("ok", "nodata", "nxdomain", "servfail", "other")


@dataclass
class Rewrite:
    domain: str
    reason: str
    detail: str


@dataclass
class Report:
    resolver: Resolver
    sent: int = 0
    answered: int = 0
    ok: int = 0
    nx: int = 0
    median_ms: Optional[float] = None
    rewrites: List[Rewrite] = field(default_factory=list)

    @property
    def lost(self) -> int:
        return self.sent - self.answered

    @property
    def state(self) -> str:
        """up, refused (replies, but never with an address or NXDOMAIN) or down."""
        if not self.answered:
            return "down"
        return "up" if self.ok or self.nx else "refused"

    @property
    def reachable(self) -> bool:
        return self.answered > 0

    @property
    def loss_pct(self) -> float:
        return 100.0 * self.lost / self.sent if self.sent else 0.0


def _bogus(addr: str) -> bool:
    try:
        return not ipaddress.ip_address(addr).is_global
    except ValueError:
        return True


def _net24(addr: str) -> str:
    return addr.rsplit(".", 1)[0]


def analyze(resolvers: Iterable[Resolver], attempts: Iterable[Attempt]) -> List[Report]:
    resolvers = list(resolvers)
    reports = {r: Report(r) for r in resolvers}
    times: Dict[Resolver, List[float]] = defaultdict(list)
    addrs: Dict[str, Dict[Resolver, Set[str]]] = defaultdict(lambda: defaultdict(set))
    nx: Dict[str, Set[Resolver]] = defaultdict(set)
    other_replies: Dict[str, Dict[Resolver, int]] = defaultdict(lambda: defaultdict(int))

    for a in attempts:
        rep = reports[a.resolver]
        rep.sent += 1
        if a.status not in REPLIED:
            continue
        rep.answered += 1
        if a.ms is not None:
            times[a.resolver].append(a.ms)
        if a.status == "ok":
            rep.ok += 1
            if a.addresses:
                addrs[a.domain][a.resolver].update(a.addresses)
        elif a.status == "nxdomain":
            reports[a.resolver].nx += 1
            nx[a.domain].add(a.resolver)
        else:
            other_replies[a.domain][a.resolver] += 1

    for r, rep in reports.items():
        if times[r]:
            rep.median_ms = statistics.median(times[r])

    for domain in sorted(set(addrs) | set(nx)):
        for r in resolvers:
            others = {o: s for o, s in addrs[domain].items() if o != r}
            seen = set().union(*others.values()) if others else set()
            mine = addrs[domain].get(r, set())
            rewrite = None
            if r in nx[domain] and not mine:
                other_nx = len([o for o in nx[domain] if o != r])
                if len(others) >= 2 and len(others) > other_nx:
                    rewrite = Rewrite(domain, "nxdomain",
                                      "NXDOMAIN while %d other resolvers return addresses" % len(others))
            elif mine:
                bad = sorted(a for a in mine if _bogus(a) and a not in seen)
                if bad:
                    rewrite = Rewrite(domain, "bogus", "returns " + ", ".join(bad))
                elif len(others) >= 2:
                    nets = {_net24(a) for a in seen}
                    if mine.isdisjoint(seen) and not any(_net24(a) in nets for a in mine):
                        rewrite = Rewrite(domain, "unseen",
                                          "returns %s, absent from every other answer"
                                          % ", ".join(sorted(mine)))
            if rewrite:
                reports[r].rewrites.append(rewrite)

    return sorted(reports.values(), key=rank_key)


def rank_key(rep: Report):
    return (rep.state != "up", bool(rep.rewrites), rep.median_ms if rep.median_ms is not None else 0.0)


def verdict(reports: Iterable[Report]) -> Optional[Report]:
    """Fastest resolver that answered with addresses and no suspicious reply."""
    good = [r for r in reports if r.ok and not r.rewrites and r.median_ms is not None]
    return min(good, key=lambda r: r.median_ms) if good else None
