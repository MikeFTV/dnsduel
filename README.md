# dnsduel

dnsduel sends the same DNS questions to a set of public resolvers from your own machine and tells you which ones answer, how fast, and which ones give answers that differ from everyone else's.

## Why

Cloudflare had to withdraw its 1.1.1.1 resolver from Belgium, and the news went around: [the Hacker News thread](https://news.ycombinator.com/item?id=50836021) reached 1190 points and 726 comments, and Cloudflare explained the situation in [its own post](https://blog.cloudflare.com/1111-withdrawal-from-belgium/). The obvious follow-up question is what still works from where you sit. A resolver can answer fast and still refuse your network. Worse, it can hand back an address that no other resolver agrees with. Whether that happens depends on your network, so the only useful test is one that runs on your network.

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
#  Resolver    Address         State    Median   Lost  Rewrites
1  Cloudflare  1.1.1.1         up         7 ms   0/15         0
2  Google      8.8.8.8         up        11 ms   0/15         0
3  system      127.0.0.53      up        12 ms   0/15         0
4  DNS4EU      86.54.11.100    up        12 ms   0/15         0
5  AdGuard     94.140.14.14    up        20 ms   0/15         0
6  Quad9       9.9.9.9         REFUSED    9 ms   0/15         0
7  OpenDNS     208.67.222.222  REFUSED   10 ms   0/15         0
8  Mullvad     194.242.2.2     REFUSED   18 ms  12/15         0

Verdict: Cloudflare (1.1.1.1) is the fastest with no rewrite detected, median 7 ms.
```

## States

| Value | Meaning |
|---|---|
| `up` | The resolver answered with addresses. |
| `REFUSED` | The resolver replied with an error code or an empty answer instead of an address, such as REFUSED (code 5): it will not answer queries from your network. dnsduel is working. On the network used for the capture above, OpenDNS, Quad9 and Mullvad did this. |
| `DOWN` | No reply to any question. |
| `Rewrites` | Suspicious answers from this resolver. Counted: a non-global address (such as 0.0.0.0) that no other resolver returned; an address that no other answer matches, same /24 included, when at least two others answered with addresses; NXDOMAIN while at least two others return addresses and more of them do than answer NXDOMAIN. `-` means no reply. |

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
* The check needs company. With fewer than three resolvers answering there is nothing to compare against: only non-global addresses (0.0.0.0, loopback, private ranges) that no other resolver returned are caught. An unseen address or an NXDOMAIN needs at least two other resolvers answering with addresses.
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
