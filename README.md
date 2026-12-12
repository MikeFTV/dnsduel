# dnsduel

dnsduel sends the same DNS questions to a set of public resolvers from your own machine and tells you which ones answer, how fast, and which ones give answers that differ from everyone else's.

## Why

Cloudflare had to withdraw its 1.1.1.1 resolver from Belgium, and the news went around: [the Hacker News thread](https://news.ycombinator.com/item?id=50836021) reached 1190 points and 726 comments, and Cloudflare explained the situation in [its own post](https://blog.cloudflare.com/1111-withdrawal-from-belgium/). The obvious follow-up question is what still works from where you sit. A resolver can be reachable and slow. It can be fast and refuse you. It can answer quickly with an address that is not the real one. Whether that happens depends on your network, so the only useful test is one that runs on your network.

![demo](docs/demo.gif)

![capture](docs/capture.png)

## Install

You need Python 3.9 or newer. There are no dependencies.

```
pipx install git+https://github.com/MikeFTV/dnsduel
```

`pip install git+https://github.com/MikeFTV/dnsduel` inside a virtual environment works too, and so does `python -m dnsduel` from a checkout.

## Try it

Run it with no arguments:

```
dnsduel
```

It asks each resolver for the A records of five domains (wikipedia.org, example.com, python.org, archlinux.org, debian.org), three times each, all at once. That is 15 questions per resolver. Here is what it printed on my machine:

```
#  Resolver    Address         State  Median   Lost  Rewrites
1  system      127.0.0.53      up       0 ms   0/15         0
2  DNS4EU      86.54.11.100    up       7 ms   0/15         0
3  Cloudflare  1.1.1.1         up      12 ms   0/15         0
4  Google      8.8.8.8         up      14 ms   0/15         0
5  AdGuard     94.140.14.14    up      21 ms   0/15         0
6  OpenDNS     208.67.222.222  ERROR   15 ms   0/15         0
7  Quad9       9.9.9.9         ERROR   15 ms   0/15         0
8  Mullvad     194.242.2.2     ERROR   23 ms  12/15         0

Verdict: system (127.0.0.53) is the fastest that answers correctly, median 0 ms.
```

How to read it. `system` is whatever `/etc/resolv.conf` points to; here that is a local caching stub on 127.0.0.53, which is why it says 0 ms. The three `ERROR` rows replied, but with a DNS error code instead of an address. I checked by hand: OpenDNS, Quad9 and Mullvad all returned REFUSED (code 5) to plain UDP queries from this machine. I did not find out why. `Lost` counts questions that got no reply at all, and Mullvad dropped 12 of 15. `Rewrites` counts suspicious answers, and it is 0 everywhere in this run.

When a resolver does return something suspicious, a line under the table names it, for example `! Foo: example.com returns 0.0.0.0, absent from every other answer`.

## How it works

```
 domains x tries                one UDP packet per question
 +-----------------+  threads  +-----------------------------+
 | example.com  x3 | --------> | 1.1.1.1   8.8.8.8   9.9.9.9 |
 | python.org   x3 |           | 208.67.222.222  system ...  |
 | ...             | <-------- |                             |
 +-----------------+  replies  +-----------------------------+
          |
          v
 per resolver: replied? median latency, lost packets
          |
          v
 compare each answer with what the other resolvers said:
   NXDOMAIN while others give addresses  -> rewrite
   0.0.0.0, 127.x, private address       -> rewrite
   address nobody else returned          -> rewrite
          |
          v
 ranked table + verdict (fastest resolver with no rewrite)
```

The DNS packets are built and parsed by hand with the standard library, including name compression. Replies whose transaction ID does not match are ignored.

## Options

| Option | Meaning |
|---|---|
| `--domains a.org,b.com` | Domains to look up. Default: the five above. |
| `--add IP[:port]` | Test one more resolver. Can be repeated. |
| `--only TEXT` | Keep only resolvers whose name or address contains TEXT. Can be repeated. |
| `--tries N` | Questions per domain and resolver. Default 3. |
| `--timeout SECONDS` | How long to wait for each reply. Default 2. |
| `--json` | Print JSON instead of the table. |
| `--version` | Print the version. |

The exit code is 1 when no resolver replied at all, 2 for a bad option, and 0 otherwise. Colors appear only on a terminal, and `NO_COLOR` turns them off.

The built-in list: Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9 9.9.9.9, OpenDNS 208.67.222.222, AdGuard 94.140.14.14, Mullvad 194.242.2.2 and DNS4EU 86.54.11.100 (its unfiltered address). Up to two IPv4 nameservers from `/etc/resolv.conf` are added as `system`.

## Limits

* Plain UDP on port 53 only. DNS over HTTPS and DNS over TLS are not tested, so a resolver that refuses UDP from you may still work in a browser.
* IPv4 only: it asks for A records and ignores IPv6 nameservers.
* A different address is not always a lie. CDNs hand out different servers depending on where you are and when you ask. To limit false alarms the tool treats two addresses in the same /24 as agreeing, and it only flags a resolver when at least two others answered. It still gets it wrong sometimes: while I was testing, github.com made my system resolver look like a liar because it returned 20.250.119.67 where the others returned other addresses, so github.com is not in the default list.
* The check needs company. With fewer than three resolvers answering there is nothing to compare against, and only the obvious cases (NXDOMAIN, 0.0.0.0, loopback, private ranges) are caught.
* Medians depend on timing noise and on caches. A local stub reads as 0 ms.
* A burst of queries can trip rate limits on some resolvers. Lower `--tries` if that bothers you.

## Tests

```
python -m pip install pytest
python -m pytest -q
```

The tests need no network. They include local fake DNS servers on 127.0.0.1: an honest one, one that answers 0.0.0.0, one that says NXDOMAIN and one that never replies.

## License

MIT, see [LICENSE](LICENSE).
