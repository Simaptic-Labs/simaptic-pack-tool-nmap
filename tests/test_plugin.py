from types import SimpleNamespace

import pytest
from simaptic.server.core.exceptions import PluginValidationException
from tool_nmap_pack import nmap_run
from tool_nmap_pack import plugin as plugin_mod
from tool_nmap_pack.nmap_run import proxy_failure_reason
from tool_nmap_pack.plugin import Plugin, missing_core_features


@pytest.fixture(autouse=True)
def _socks_ok(monkeypatch):
    # The real beacon_supports_socks consults main_menu.beacontypesv2; the bare
    # plugin has none, so default it to True and let one test flip it False.
    monkeypatch.setattr(plugin_mod, "beacon_supports_socks", lambda mm, lang: True)


@pytest.fixture(autouse=True)
def _server_binaries_present(monkeypatch):
    # execute() preflights nmap/proxychains4 on PATH; default them present so
    # these tests do not depend on the host having them, and let the
    # missing-binary test flip them absent.
    monkeypatch.setattr(nmap_run.shutil, "which", lambda name: f"/usr/bin/{name}")


def _bare_plugin(beacon=None):
    """A Plugin instance without BasePlugin.__init__, wired with just the
    collaborators execute() touches and a recording run_tool."""
    p = object.__new__(Plugin)
    found = (
        beacon
        if beacon is not None
        else SimpleNamespace(name="winbox", language="python")
    )
    p.main_menu = SimpleNamespace(
        beaconsv2=SimpleNamespace(
            get_by_id=lambda db, v: found if v == "SESSION1" else None,
            get_by_name=lambda db, v: found if v == "winbox" else None,
        )
    )
    p.calls = []
    p.run_tool = lambda db, **kw: p.calls.append(kw) or SimpleNamespace(id=7)
    return p


def _opts(**over):
    base = {
        "Beacon": "winbox",
        "Targets": "10.0.0.1",
        "ScanProfile": "top-ports",
        "Ports": "",
        "ExtraArgs": "",
        "ProxyDNS": "False",
    }
    base.update(over)
    return base


def test_privileged_execution_is_on():
    assert Plugin.privileged_execution is True


def test_execute_calls_run_tool_with_forced_flags_and_guard():
    p = _bare_plugin()
    result = p.execute(_opts(), db=None, user=None)
    assert "task 7" in result
    (kw,) = p.calls
    assert kw["executable"] == "nmap"
    assert kw["argv"][:2] == ["-sT", "-Pn"]
    assert kw["argv"][-1] == "10.0.0.1"
    assert kw["result_check"] is proxy_failure_reason
    assert kw["proxy_dns"] is False


def test_execute_proxy_dns_true_when_requested():
    p = _bare_plugin()
    p.execute(_opts(ProxyDNS="True"), db=None, user=None)
    assert p.calls[0]["proxy_dns"] is True


def test_execute_resolves_beacon_by_session_id():
    beacon = SimpleNamespace(name="by-id", language="python")
    p = _bare_plugin(beacon=beacon)
    p.execute(_opts(Beacon="SESSION1"), db=None, user=None)
    assert p.calls  # resolved and ran
    # Pin the keyword the core requires (regression to agent= would TypeError
    # against the real run_tool) and that the resolved beacon flows through.
    assert p.calls[0]["beacon"] is beacon


def test_execute_rejects_unknown_beacon():
    p = _bare_plugin()
    with pytest.raises(PluginValidationException, match="no beacon"):
        p.execute(_opts(Beacon="ghost"), db=None, user=None)


def test_execute_rejects_beacon_without_socks(monkeypatch):
    monkeypatch.setattr(plugin_mod, "beacon_supports_socks", lambda mm, lang: False)
    p = _bare_plugin()
    with pytest.raises(PluginValidationException, match="SOCKS"):
        p.execute(_opts(), db=None, user=None)
    assert p.calls == []  # never launched


def test_execute_rejects_bad_profile():
    p = _bare_plugin()
    with pytest.raises(PluginValidationException, match="profile"):
        p.execute(_opts(ScanProfile="stealthy"), db=None, user=None)
    assert p.calls == []  # never launched


def test_execute_rejects_empty_targets():
    p = _bare_plugin()
    with pytest.raises(PluginValidationException, match="target"):
        p.execute(_opts(Targets="  "), db=None, user=None)


def test_execute_rejects_when_server_binary_missing(monkeypatch):
    # No bundled tool_environment: if nmap/proxychains4 are not on the server's
    # PATH the plugin must fail fast with a clear install hint, not launch a
    # run that dies with a raw FileNotFoundError / opaque proxychains message.
    monkeypatch.setattr(nmap_run.shutil, "which", lambda name: None)
    p = _bare_plugin()
    with pytest.raises(PluginValidationException, match="apt-get install"):
        p.execute(_opts(), db=None, user=None)
    assert p.calls == []  # never launched


def test_feature_gate_flags_a_core_without_the_runner():
    stale = SimpleNamespace(main_menu=SimpleNamespace(beaconsv2=object()))
    missing = missing_core_features(stale)
    assert "run_tool" in missing
    assert "main_menu.toolrunnerv2" in missing
