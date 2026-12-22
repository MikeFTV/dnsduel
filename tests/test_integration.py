import json

import pytest

from dnsduel import cli
from dnsduel.analysis import analyze, verdict
from dnsduel.probe import Attempt, Resolver, run_probes

from fake_dns import FakeServer, honest_ip

DOMAINS = ["one.test", "two.test"]


@pytest.fixture
def servers():
    with FakeServer("honest") as h1, FakeServer("honest") as h2, \
            FakeServer("zero") as liar, FakeServer("mute") as mute:
        yield h1, h2, liar, mute


def test_four_fake_servers(servers):
    h1, h2, liar, mute = servers
    rs = [Resolver("h1", "127.0.0.1", h1.port), Resolver("h2", "127.0.0.1", h2.port),
          Resolver("liar", "127.0.0.1", liar.port), Resolver("mute", "127.0.0.1", mute.port)]
    att = run_probes(rs, DOMAINS, tries=2, timeout=0.4)
    assert len(att) == 16
    assert {a.addresses[0] for a in att if a.resolver == rs[0] and a.domain == "one.test"} \
        == {honest_ip("one.test")}
    reps = {r.resolver.name: r for r in analyze(rs, att)}
    assert reps["h1"].reachable and not reps["h1"].rewrites and reps["h1"].lost == 0
    assert reps["liar"].reachable
    assert sorted(w.domain for w in reps["liar"].rewrites) == DOMAINS
    assert reps["liar"].rewrites[0].reason == "bogus"
    assert not reps["mute"].reachable and reps["mute"].lost == 4
    assert reps["mute"].state == "down" and reps["h1"].state == "up"
    assert verdict(list(reps.values())).resolver.name in ("h1", "h2")


def test_nxdomain_server_is_flagged():
    with FakeServer("honest") as a, FakeServer("honest") as b, FakeServer("nx") as n:
        rs = [Resolver("a", "127.0.0.1", a.port), Resolver("b", "127.0.0.1", b.port),
              Resolver("n", "127.0.0.1", n.port)]
        reps = {r.resolver.name: r for r in analyze(rs, run_probes(rs, DOMAINS, 1, 0.4))}
    assert [w.reason for w in reps["n"].rewrites] == ["nxdomain"] * 2


def _argv(servers, *extra):
    h1, h2, liar, mute = servers
    args = ["--only", "custom"]
    for s in servers:
        args += ["--add", "127.0.0.1:%d" % s.port]
    return args + ["--domains", ",".join(DOMAINS), "--tries", "2", "--timeout", "0.4", *extra]


def test_cli_table_no_color_when_not_a_tty(servers, capsys):
    assert cli.main(_argv(servers)) == 0
    out = capsys.readouterr().out
    assert "\033[" not in out
    assert "Verdict:" in out and "DOWN" in out and "Rewrites" in out
    assert "with no rewrite detected" in out


def test_cli_json(servers, capsys):
    assert cli.main(_argv(servers, "--json")) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["domains"] == DOMAINS and len(data["resolvers"]) == 4
    liar = [r for r in data["resolvers"] if r["rewrites"]]
    assert len(liar) == 1 and liar[0]["rewrites"][0]["reason"] == "bogus"
    assert sum(not r["reachable"] for r in data["resolvers"]) == 1
    assert data["verdict"]["host"] == "127.0.0.1"


def test_cli_exit_code_when_nobody_answers(capsys):
    with FakeServer("mute") as m:
        code = cli.main(["--only", "custom", "--add", "127.0.0.1:%d" % m.port,
                         "--domains", "a.test", "--tries", "1", "--timeout", "0.2"])
    assert code == 1
    assert "no resolver" in capsys.readouterr().out


def test_cli_color_on_tty_and_no_color(monkeypatch):
    class Tty:
        def isatty(self):
            return True

    monkeypatch.delenv("NO_COLOR", raising=False)
    assert cli.use_color(Tty())
    monkeypatch.setenv("NO_COLOR", "1")
    assert not cli.use_color(Tty())


def test_cli_version_and_bad_args(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0 and capsys.readouterr().out.startswith("dnsduel ")
    for bad in (["--add", "nope"], ["--add", "1.2.3.4:99999"], ["--tries", "0"],
                ["--only", "zzz-no-match"]):
        with pytest.raises(SystemExit) as e:
            cli.main(bad)
        assert e.value.code == 2


def test_system_resolvers_parse(tmp_path):
    f = tmp_path / "resolv.conf"
    f.write_text("# c\nnameserver 192.0.2.7\nnameserver ::1\nsearch x\nnameserver 192.0.2.8\n")
    assert [r.host for r in cli.system_resolvers(str(f))] == ["192.0.2.7", "192.0.2.8"]
    assert cli.system_resolvers(str(tmp_path / "missing")) == []


def test_table_shows_refused_state():
    a = Resolver("a", "10.0.0.1")
    rep = analyze([a], [Attempt(a, "x.org", "other", 12.0)])[0]
    assert rep.state == "refused"
    out = cli.render([rep], None, False)
    assert "REFUSED" in out and "ERROR" not in out


def test_invalid_domain_exits_2_without_traceback(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--domains", "a..b", "--only", "custom"])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "invalid domain 'a..b'" in err and "Traceback" not in err


def test_nodata_reply_is_not_ok():
    with FakeServer("nodata") as srv:
        r = Resolver("nodata", "127.0.0.1", srv.port)
        att = run_probes([r], ["one.test"], tries=1, timeout=0.4)
    assert att[0].status == "nodata" and not att[0].addresses
    rep = analyze([r], att)[0]
    assert rep.ok == 0 and rep.state == "refused" and verdict([rep]) is None


def test_idn_domain_is_answered():
    with FakeServer("honest") as h:
        att = run_probes([Resolver("h", "127.0.0.1", h.port)], ["bücher.de"], tries=1, timeout=0.5)
    assert att[0].status == "ok"


def test_empty_domains_is_an_error(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--domains", "", "--only", "custom"])
    assert e.value.code == 2
    assert "--domains is empty" in capsys.readouterr().err
