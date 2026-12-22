"""Command line interface."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from typing import List, Optional, Sequence

from . import __version__, dns
from .analysis import Report, analyze, verdict
from .probe import Resolver, run_probes

BUILTIN = [
    Resolver("Cloudflare", "1.1.1.1"),
    Resolver("Google", "8.8.8.8"),
    Resolver("Quad9", "9.9.9.9"),
    Resolver("OpenDNS", "208.67.222.222"),
    Resolver("AdGuard", "94.140.14.14"),
    Resolver("Mullvad", "194.242.2.2"),
    Resolver("DNS4EU", "86.54.11.100"),
]

DEFAULT_DOMAINS = ["wikipedia.org", "example.com", "python.org", "archlinux.org", "debian.org"]


def system_resolvers(path: str = "/etc/resolv.conf") -> List[Resolver]:
    found: List[Resolver] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    try:
                        ip = ipaddress.IPv4Address(parts[1])
                    except ValueError:
                        continue  # IPv6 or garbage: dnsduel is IPv4 only
                    found.append(Resolver("system", str(ip)))
    except OSError:
        pass
    return found[:2]


def parse_addr(text: str) -> Resolver:
    host, _, port = text.partition(":")
    try:
        ipaddress.IPv4Address(host)
        number = int(port) if port else 53
        if not 0 < number < 65536:
            raise ValueError
    except ValueError:
        raise argparse.ArgumentTypeError("expected IPv4[:port], got %r" % text)
    return Resolver("custom", host, number)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dnsduel",
        description="Compare public DNS resolvers from your own network: "
                    "who answers, how fast, and who rewrites answers.")
    p.add_argument("--domains", help="comma-separated domains to look up (default: %s)"
                   % ",".join(DEFAULT_DOMAINS))
    p.add_argument("--add", action="append", default=[], type=parse_addr, metavar="IP[:port]",
                   help="also test this resolver (repeatable)")
    p.add_argument("--only", action="append", default=[], metavar="TEXT",
                   help="keep only resolvers whose name or address contains TEXT (repeatable)")
    p.add_argument("--tries", type=int, default=3, help="queries per domain and resolver (default 3)")
    p.add_argument("--timeout", type=float, default=2.0, help="seconds to wait per query (default 2)")
    p.add_argument("--json", action="store_true", help="print JSON instead of the table")
    p.add_argument("--version", action="version", version="dnsduel " + __version__)
    return p


def use_color(stream) -> bool:
    return bool(getattr(stream, "isatty", lambda: False)()) and not os.environ.get("NO_COLOR")


def label(rep: Report) -> str:
    r = rep.resolver
    return "%s:%d" % (r.host, r.port) if r.port != 53 else r.host


def to_dict(reps: Sequence[Report], best: Optional[Report], domains, tries, timeout) -> dict:
    return {
        "version": __version__,
        "domains": list(domains),
        "tries": tries,
        "timeout": timeout,
        "resolvers": [{
            "name": r.resolver.name,
            "host": r.resolver.host,
            "port": r.resolver.port,
            "state": r.state,
            "reachable": r.reachable,
            "sent": r.sent,
            "answered": r.answered,
            "lost": r.lost,
            "loss_pct": round(r.loss_pct, 1),
            "median_ms": None if r.median_ms is None else round(r.median_ms, 1),
            "rewrites": [{"domain": w.domain, "reason": w.reason, "detail": w.detail}
                         for w in r.rewrites],
        } for r in reps],
        "verdict": None if best is None else {"name": best.resolver.name,
                                              "host": best.resolver.host,
                                              "port": best.resolver.port},
    }


def render(reps: Sequence[Report], best: Optional[Report], color: bool) -> str:
    def paint(text: str, code: str) -> str:
        return "\033[%sm%s\033[0m" % (code, text) if color else text

    rows = []
    for i, r in enumerate(reps, 1):
        med = "%.0f ms" % r.median_ms if r.reachable else "-"
        loss = "%d/%d" % (r.lost, r.sent)
        rew = str(len(r.rewrites)) if r.reachable else "-"
        state = {"up": "up", "refused": "REFUSED", "down": "DOWN"}[r.state]
        rows.append((str(i), r.resolver.name, label(r), state, med, loss, rew, r))
    head = ("#", "Resolver", "Address", "State", "Median", "Lost", "Rewrites")
    widths = [max(len(head[c]), *(len(row[c]) for row in rows)) for c in range(7)]
    right = {0, 4, 5, 6}

    def cell(text: str, c: int) -> str:
        return text.rjust(widths[c]) if c in right else text.ljust(widths[c])

    out = [paint("  ".join(cell(h, c) for c, h in enumerate(head)), "1")]
    for row in rows:
        rep = row[7]
        cells = [cell(row[c], c) for c in range(7)]
        if rep.state != "up":
            line = paint("  ".join(cells), "31")
        elif rep.rewrites:
            line = paint("  ".join(cells), "33")
        else:
            cells[3] = paint(cells[3], "32")
            line = "  ".join(cells)
        out.append(line)
    for r in reps:
        for w in r.rewrites:
            out.append(paint("  ! %s: %s %s" % (r.resolver.name, w.domain, w.detail), "33"))
    out.append("")
    if best is None:
        out.append(paint("Verdict: no resolver gave clean answers.", "31;1"))
    else:
        out.append(paint("Verdict: %s (%s) is the fastest with no rewrite detected, median %.0f ms."
                         % (best.resolver.name, label(best), best.median_ms), "32;1"))
    return "\n".join(out)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.tries < 1 or args.timeout <= 0:
        build_parser().error("--tries must be >= 1 and --timeout > 0")
    domains = [d.strip() for d in args.domains.split(",") if d.strip()] if args.domains is not None else DEFAULT_DOMAINS
    if not domains:
        build_parser().error("--domains is empty")
    for d in domains:
        try:
            dns.build_query(d)
        except dns.DNSError as exc:
            build_parser().error(f"invalid domain {d!r}: {exc}")

    pool = BUILTIN + system_resolvers() + args.add
    seen, resolvers = set(), []
    for r in pool:  # the system resolver may duplicate a built-in one
        if (r.host, r.port) not in seen:
            seen.add((r.host, r.port))
            resolvers.append(r)
    if args.only:
        needles = [n.lower() for n in args.only]
        resolvers = [r for r in resolvers
                     if any(n in r.name.lower() or n in r.host for n in needles)]
        if not resolvers:
            build_parser().error("--only matched no resolver")

    attempts = run_probes(resolvers, domains, args.tries, args.timeout)
    reps = analyze(resolvers, attempts)
    best = verdict(reps)
    if args.json:
        print(json.dumps(to_dict(reps, best, domains, args.tries, args.timeout), indent=2))
    else:
        print(render(reps, best, use_color(sys.stdout)))
    return 0 if any(r.reachable for r in reps) else 1
