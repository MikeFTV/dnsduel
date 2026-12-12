from dnsduel.analysis import analyze, verdict
from dnsduel.probe import Attempt, Resolver


def ok(r, d, ips, ms=10.0):
    return Attempt(r, d, "ok", ms, tuple(ips))


def test_clean_resolvers_have_no_rewrites():
    a, b, c = (Resolver(n, "10.0.0.%d" % i) for i, n in enumerate("abc"))
    att = [ok(r, "x.org", ["8.8.4.4"], ms) for r, ms in ((a, 5), (b, 9), (c, 7))]
    reps = analyze([a, b, c], att)
    assert all(not r.rewrites for r in reps)
    assert verdict(reps).resolver == a


def test_isolated_nxdomain_and_private_ip_and_unseen_ip():
    a, b, c, d, e = (Resolver(n, "10.0.0.%d" % i) for i, n in enumerate("abcde"))
    att = [ok(a, "x.org", ["8.8.4.4"]), ok(b, "x.org", ["8.8.4.4"]),
           Attempt(c, "x.org", "nxdomain", 3.0),
           ok(d, "x.org", ["192.168.1.1"]),
           ok(e, "x.org", ["45.9.9.9"])]
    reps = {r.resolver.name: r for r in analyze([a, b, c, d, e], att)}
    assert [w.reason for w in reps["c"].rewrites] == ["nxdomain"]
    assert [w.reason for w in reps["d"].rewrites] == ["bogus"]
    assert [w.reason for w in reps["e"].rewrites] == ["unseen"]
    assert not reps["a"].rewrites and not reps["b"].rewrites


def test_same_slash24_is_not_flagged():
    rs = [Resolver(n, "10.0.0.%d" % i) for i, n in enumerate("abc")]
    att = [ok(rs[0], "x.org", ["8.8.4.4"]), ok(rs[1], "x.org", ["8.8.4.4"]),
           ok(rs[2], "x.org", ["8.8.4.9"])]
    assert not any(r.rewrites for r in analyze(rs, att))


def test_loss_median_and_reachability():
    a, b = Resolver("a", "10.0.0.1"), Resolver("b", "10.0.0.2")
    att = [ok(a, "x.org", ["8.8.4.4"], 10), ok(a, "x.org", ["8.8.4.4"], 30),
           Attempt(a, "x.org", "timeout"),
           Attempt(b, "x.org", "timeout"), Attempt(b, "x.org", "timeout")]
    reps = {r.resolver.name: r for r in analyze([a, b], att)}
    assert reps["a"].median_ms == 20 and reps["a"].lost == 1
    assert round(reps["a"].loss_pct) == 33
    assert not reps["b"].reachable and reps["b"].median_ms is None
    assert analyze([a, b], att)[-1].resolver == b  # unreachable ranks last


def test_refused_state():
    a = Resolver("a", "10.0.0.1")
    att = [Attempt(a, "x.org", "other", 12.0), Attempt(a, "x.org", "other", 14.0)]
    rep = analyze([a], att)[0]
    assert rep.state == "refused" and rep.reachable and rep.median_ms == 13
    assert verdict([rep]) is None


def test_nodata_is_not_ok_and_never_wins_the_verdict():
    a, b = Resolver("a", "10.0.0.1"), Resolver("b", "10.0.0.2")
    att = [Attempt(a, "x.org", "nodata", 1.0),
           ok(b, "x.org", ["8.8.4.4"], 50)]
    reps = {r.resolver.name: r for r in analyze([a, b], att)}
    assert reps["a"].ok == 0 and reps["a"].answered == 1
    assert reps["a"].state == "refused"
    assert verdict(reps.values()).resolver == b


def test_missing_ms_is_excluded_from_medians():
    a = Resolver("a", "10.0.0.1")
    att = [ok(a, "x.org", ["8.8.4.4"], 20), Attempt(a, "x.org", "servfail", None),
           ok(a, "x.org", ["8.8.4.4"], 30)]
    assert analyze([a], att)[0].median_ms == 25


def test_only_missing_ms_gives_no_median():
    a = Resolver("a", "10.0.0.1")
    assert analyze([a], [Attempt(a, "x.org", "servfail", None)])[0].median_ms is None
