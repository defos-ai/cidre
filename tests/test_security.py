"""Security-focused tests: nothing here touches the real firewall or network."""

import argparse
import subprocess

import pytest

from cidre import cli
from cidre.cidrs.cidr_file import InvalidCidrFile, read_cidrs, cidr_path
from cidre.firewalls import ufw_firewall, iptables_firewall


def make_store(tmp_path, cc="xx", ipv4=None, ipv6=None):
    for version, lines in (("ipv4", ipv4), ("ipv6", ipv6)):
        if lines is None:
            continue
        folder = tmp_path / version
        folder.mkdir(exist_ok=True)
        (folder / f"{cc}.cidr").write_text("".join(f"{l}\n" for l in lines))
    return str(tmp_path)


@pytest.fixture
def calls(monkeypatch):
    """Record every subprocess.run call instead of running it."""
    recorded = []

    def fake_run(args, **kwargs):
        recorded.append((args, kwargs))
        # `iptables -C` (rule exists?) answers "no" so the rule gets inserted.
        rc = 1 if isinstance(args, list) and "-C" in args else 0
        return subprocess.CompletedProcess(args, rc)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/sbin/{name}")
    return recorded


# --- CIDR file validation -------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "1.2.3.0/24; touch /tmp/pwned",
        "1.2.3.0/24 && reboot",
        "$(id)",
        "1.2.3.4/24",  # host bits set: not a canonical network
        "any",
        "-h",
    ],
)
def test_invalid_lines_are_rejected(tmp_path, line):
    store = make_store(tmp_path, ipv4=["5.6.7.0/24", line])
    with pytest.raises(InvalidCidrFile):
        read_cidrs(cidr_path(store, "ipv4", "XX"), "ipv4")


def test_wrong_ip_version_is_rejected(tmp_path):
    store = make_store(tmp_path, ipv4=["2001:db8::/32"])
    with pytest.raises(InvalidCidrFile, match="not an ipv4 network"):
        read_cidrs(cidr_path(store, "ipv4", "XX"), "ipv4")


def test_non_ascii_is_rejected(tmp_path):
    folder = tmp_path / "ipv4"
    folder.mkdir()
    (folder / "xx.cidr").write_bytes("1.2.3.0/24\n\u00e9\n".encode())
    with pytest.raises(InvalidCidrFile, match="non-ASCII"):
        read_cidrs(cidr_path(str(tmp_path), "ipv4", "XX"), "ipv4")


@pytest.mark.parametrize("cc", ["../etc", "x/", "", "xyz", "1a"])
def test_country_code_cannot_escape_store(tmp_path, cc):
    with pytest.raises(ValueError):
        cidr_path(str(tmp_path), "ipv4", cc)


# --- ufw ------------------------------------------------------------------


def test_ufw_runs_without_shell(tmp_path, calls):
    store = make_store(tmp_path, ipv4=["1.2.3.0/24"], ipv6=["2001:db8::/32"])

    assert ufw_firewall.UfwFirewall(store).apply("deny", ["XX"]) is True

    assert [args for args, _ in calls] == [
        ["ufw", "deny", "from", "1.2.3.0/24"],
        ["ufw", "deny", "from", "2001:db8::/32"],
    ]
    assert all(not kw.get("shell") for _, kw in calls)


def test_ufw_injection_never_reaches_a_command(tmp_path, calls):
    store = make_store(tmp_path, ipv4=["1.2.3.0/24", "5.6.7.0/24; touch /tmp/pwned"])

    with pytest.raises(InvalidCidrFile):
        ufw_firewall.UfwFirewall(store).apply("deny", ["XX"])

    # Validation runs before any rule, so nothing is half-applied.
    assert calls == []


def test_ufw_applies_ipv6_when_ipv4_is_empty(tmp_path, calls):
    store = make_store(tmp_path, ipv4=[], ipv6=["2001:db8::/32"])

    assert ufw_firewall.UfwFirewall(store).apply("deny", ["XX"]) is True
    assert [args for args, _ in calls] == [["ufw", "deny", "from", "2001:db8::/32"]]


def test_ufw_applies_ipv4_when_ipv6_is_missing(tmp_path, calls):
    store = make_store(tmp_path, ipv4=["1.2.3.0/24"])

    assert ufw_firewall.UfwFirewall(store).apply("deny", ["XX"]) is True
    assert len(calls) == 1


def test_ufw_reports_failure_when_country_has_no_data(tmp_path, calls):
    store = make_store(tmp_path, cc="yy", ipv4=["1.2.3.0/24"])

    # XX has nothing; YY is still applied, but the overall result is a failure.
    assert ufw_firewall.UfwFirewall(store).apply("deny", ["XX", "YY"]) is False
    assert [args for args, _ in calls] == [["ufw", "deny", "from", "1.2.3.0/24"]]


def test_ufw_rejects_unknown_action(tmp_path, calls):
    store = make_store(tmp_path, ipv4=["1.2.3.0/24"])
    with pytest.raises(ValueError):
        ufw_firewall.UfwFirewall(store).apply("delete", ["XX"])
    assert calls == []


# --- iptables -------------------------------------------------------------


def test_iptables_applies_both_families(tmp_path, calls):
    store = make_store(tmp_path, ipv4=[], ipv6=["2001:db8::/32"])

    assert iptables_firewall.IpTablesFirewall(store).apply("deny", ["XX"]) is True

    commands = [args for args, _ in calls]
    assert ["ipset", "add", "cidre_xx_blocklist_ipv6", "2001:db8::/32", "-exist"] in commands
    assert commands[-1][:2] == ["ip6tables", "-I"]
    assert commands[-1][-1] == "DROP"


def test_iptables_does_not_stack_duplicate_rules(tmp_path, monkeypatch):
    store = make_store(tmp_path, ipv4=["1.2.3.0/24"])
    recorded = []

    def fake_run(args, **kwargs):
        recorded.append(args)
        return subprocess.CompletedProcess(args, 0)  # `-C` says: already present

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/sbin/{name}")

    assert iptables_firewall.IpTablesFirewall(store).apply("deny", ["XX"]) is True
    assert not any(args[:2] == ["iptables", "-I"] for args in recorded)


def test_iptables_rejects_unknown_action(tmp_path, calls):
    store = make_store(tmp_path, ipv4=["1.2.3.0/24"])
    with pytest.raises(ValueError):
        iptables_firewall.IpTablesFirewall(store).apply("flush", ["XX"])
    assert calls == []


def test_cli_apply_reports_invalid_file_as_failure(tmp_path, calls, caplog):
    store = make_store(tmp_path, ipv4=["$(reboot)"])

    assert cli.apply(cli.Firewall.UFW, "deny", ["XX"], store) is False
    assert "Refusing to apply rules" in caplog.text
    assert calls == []


# --- proxy ----------------------------------------------------------------


@pytest.mark.parametrize(
    "value, expected",
    [
        ("", None),
        ("  ", None),
        ("http://proxy.example:8080", "http://proxy.example:8080"),
        ("http://user:p%40ss@10.0.0.1:3128", "http://user:p%40ss@10.0.0.1:3128"),
        ("user:pass@10.0.0.1:3128", "http://user:pass@10.0.0.1:3128"),
        ("https://proxy.example:443/", "https://proxy.example:443/"),
    ],
)
def test_proxy_url_accepts_valid(value, expected):
    assert cli.proxy_url(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "10.0.0.1:3128:user:secretpass",  # host:port:user:pass list format
        "http://proxy.example",  # no port
        "socks5://proxy.example:1080",
        "http://:8080",
        "http://proxy.example:notaport",
        "http://user:secretpass@proxy.example:8080/path",
    ],
)
def test_proxy_url_rejects_invalid_without_leaking(value):
    with pytest.raises(argparse.ArgumentTypeError) as excinfo:
        cli.proxy_url(value)
    assert "secretpass" not in str(excinfo.value)
    assert value not in str(excinfo.value)


# --- registry data → store ------------------------------------------------

from cidre.cidrs import rir_fetcher as _rir_fetcher
from cidre.cidrs.cidr_store import FsCidrStore


@pytest.mark.parametrize("cc", ["../../tmp/pwned", "..", "x/y", "", "ZZZ", "Z1", "É1"])
def test_store_refuses_unsafe_country_codes(tmp_path, cc):
    store = tmp_path / "store"
    with pytest.raises(ValueError):
        FsCidrStore(str(store)).save({cc: {"ipv4": ["1.2.3.0/24"], "ipv6": []}})
    # Nothing was written anywhere under tmp_path except (maybe) empty folders.
    assert not [p for p in tmp_path.rglob("*") if p.is_file()]


def test_fetcher_skips_records_with_unsafe_country_codes(monkeypatch, caplog):
    import requests

    body = (
        "x|ZA|ipv4|41.0.0.0|256|20080101|allocated|x\n"
        "x|../../etc/cron.d/x|ipv4|5.0.0.0|256|20080101|allocated|x\n"
        "x||ipv4|6.0.0.0|256|20080101|assigned|x\n"
        "x|za|ipv4|7.0.0.0|256|20080101|assigned|x\n"
    )

    class Resp:
        text = body
        status_code = 200

        def raise_for_status(self):
            pass

    monkeypatch.setattr(requests, "get", lambda url, **kw: Resp())

    cidrs = _rir_fetcher.RirFetcher(merge=True, proxy=None).fetch()

    assert set(cidrs) == {"ZA"}  # lower-case "za" is normalised, not dropped
    assert [str(c) for c in cidrs["ZA"]["ipv4"]] == ["7.0.0.0/24", "41.0.0.0/24"]
    assert "invalid country code" in caplog.text


def test_store_writes_atomically(tmp_path, monkeypatch):
    store = FsCidrStore(str(tmp_path))
    store.save({"ZA": {"ipv4": ["41.0.0.0/24"], "ipv6": ["2c0f::/16"]}})
    target = tmp_path / "ipv4" / "za.cidr"
    assert target.read_text() == "41.0.0.0/24\n"

    class Boom(Exception):
        pass

    def exploding():
        yield "41.0.0.0/24"
        raise Boom()

    with pytest.raises(Boom):
        store.save({"ZA": {"ipv4": exploding(), "ipv6": []}})

    # The old file is intact and no temporary file is left behind.
    assert target.read_text() == "41.0.0.0/24\n"
    assert sorted(p.name for p in (tmp_path / "ipv4").iterdir()) == ["za.cidr"]
