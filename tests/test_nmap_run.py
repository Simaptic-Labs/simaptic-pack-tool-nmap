import pytest
from tool_nmap_pack import nmap_run
from tool_nmap_pack.nmap_run import (
    DEFAULT_PROFILE,
    REQUIRED_BINARIES,
    NmapOptionError,
    build_nmap_argv,
    check_server_prerequisites,
    proxy_failure_reason,
)


def test_argv_always_forces_tcp_connect_and_no_ping():
    argv = build_nmap_argv("10.0.0.1")
    assert argv[:2] == ["-sT", "-Pn"]
    assert argv[-1] == "10.0.0.1"


def test_argv_default_profile_is_top_ports():
    argv = build_nmap_argv("10.0.0.1")
    assert "--top-ports" in argv
    assert argv[argv.index("--top-ports") + 1] == "1000"


def test_argv_multiple_targets_all_appended_last():
    argv = build_nmap_argv("10.0.0.1 10.0.0.2 192.168.0.0/24")
    assert argv[-3:] == ["10.0.0.1", "10.0.0.2", "192.168.0.0/24"]


def test_argv_ports_override():
    argv = build_nmap_argv("10.0.0.1", ports="22,80,443")
    assert argv[argv.index("-p") + 1] == "22,80,443"


def test_argv_profile_full_scans_all_ports():
    argv = build_nmap_argv("10.0.0.1", profile="full")
    assert "-p-" in argv


def test_argv_extra_args_are_shlex_tokenised():
    argv = build_nmap_argv("10.0.0.1", extra_args="--script banner -sV")
    tokens = [a for a in argv if a in {"--script", "banner", "-sV"}]
    assert tokens == ["--script", "banner", "-sV"]


def test_argv_rejects_empty_targets():
    with pytest.raises(NmapOptionError, match="target"):
        build_nmap_argv("   ")


def test_argv_rejects_unknown_profile():
    with pytest.raises(NmapOptionError, match="profile"):
        build_nmap_argv("10.0.0.1", profile="stealthy")


def test_argv_rejects_unbalanced_extra_args():
    with pytest.raises(NmapOptionError, match="extra args"):
        build_nmap_argv("10.0.0.1", extra_args="--script 'unterminated")


def test_default_profile_constant_is_valid():
    assert build_nmap_argv("10.0.0.1", profile=DEFAULT_PROFILE)


@pytest.mark.parametrize(
    "bad",
    ["-sU", "-sS", "-O", "--traceroute", "-PE", "-PS80", "-sU -sV"],
)
def test_argv_rejects_extra_args_that_leak_outside_the_proxy(bad):
    # proxychains only carries TCP connect(); raw-packet scans, OS detection
    # and host-discovery probes egress the server's real NIC. They must be
    # refused, not silently appended after the forced -sT -Pn.
    with pytest.raises(NmapOptionError, match="cannot be used"):
        build_nmap_argv("10.0.0.1", extra_args=bad)


def test_argv_allows_safe_extra_args():
    argv = build_nmap_argv("10.0.0.1", extra_args="-sV --script banner")
    assert "-sV" in argv
    assert "--script" in argv


# --- proxy_failure_reason ---------------------------------------------------

PROXY_DOWN = (
    "[proxychains] config file found: /tmp/pc.conf\n"
    "[proxychains] DLL init: proxychains-ng 4.17\n"
    "|S-chain|-<>-127.0.0.1:41923-<--denied\n"
    "|S-chain|-<>-127.0.0.1:41923-<--denied\n"
    "Starting Nmap 7.94\n"
    "Nmap done: 1 IP address (1 host up) scanned\n"
)

PROXY_OK_TARGET_REFUSED = (
    "[proxychains] DLL init: proxychains-ng 4.17\n"
    "|S-chain|-<>-127.0.0.1:41923-<><>-10.0.0.5:445-<--denied\n"
    "|S-chain|-<>-127.0.0.1:41923-<><>-10.0.0.5:22-<><>-OK\n"
    "22/tcp open ssh\n"
)

PROXY_OK_ALL_OPEN = (
    "|S-chain|-<>-127.0.0.1:41923-<><>-10.0.0.5:80-<><>-OK\n80/tcp open http\n"
)

# A live proxy whose *target* is the loopback of the compromised host itself
# (a normal pivot: find services bound only to 127.0.0.1 there). A closed port
# denies at the TARGET hop (prefixed -<><>-), which must NOT read as a dead
# bridge even though the target address is also 127.0.0.1.
PROXY_OK_LOOPBACK_TARGET_REFUSED = (
    "|S-chain|-<>-127.0.0.1:41923-<><>-127.0.0.1:445-<--denied\n"
    "|S-chain|-<>-127.0.0.1:41923-<><>-127.0.0.1:22-<><>-OK\n"
    "22/tcp open ssh\n"
)

PROXY_DOWN_TIMEOUT = (
    "[proxychains] DLL init: proxychains-ng 4.17\n"
    "|S-chain|-<>-127.0.0.1:41923-<--timeout\n"
)


def test_proxy_failure_detected_when_bridge_unreachable():
    reason = proxy_failure_reason(PROXY_DOWN)
    assert reason is not None
    assert "no working proxy" in reason


def test_proxy_failure_detected_on_bridge_timeout():
    assert proxy_failure_reason(PROXY_DOWN_TIMEOUT) is not None


def test_no_proxy_failure_when_target_refused_through_live_proxy():
    # Proxy reachable, target port closed — a legitimate result, not a failure.
    assert proxy_failure_reason(PROXY_OK_TARGET_REFUSED) is None


def test_no_proxy_failure_scanning_the_hosts_own_loopback():
    # The dead-proxy signal is a denial at the PROXY hop, not any 127.0.0.1.
    assert proxy_failure_reason(PROXY_OK_LOOPBACK_TARGET_REFUSED) is None


def test_no_proxy_failure_on_clean_scan():
    assert proxy_failure_reason(PROXY_OK_ALL_OPEN) is None


def test_no_proxy_failure_on_empty_output():
    assert proxy_failure_reason("") is None


# --- check_server_prerequisites ---------------------------------------------


def _which_missing(*missing):
    """A shutil.which stand-in that reports only the named binaries missing."""
    gone = set(missing)
    return lambda name: None if name in gone else f"/usr/bin/{name}"


def test_prerequisites_pass_when_both_binaries_present(monkeypatch):
    monkeypatch.setattr(nmap_run.shutil, "which", _which_missing())
    # No exception == prerequisites satisfied.
    assert check_server_prerequisites() is None


def test_prerequisites_fail_when_nmap_missing(monkeypatch):
    monkeypatch.setattr(nmap_run.shutil, "which", _which_missing("nmap"))
    with pytest.raises(NmapOptionError, match="nmap") as exc:
        check_server_prerequisites()
    assert "apt-get install" in str(exc.value)


def test_prerequisites_fail_when_proxychains_missing(monkeypatch):
    monkeypatch.setattr(nmap_run.shutil, "which", _which_missing("proxychains4"))
    with pytest.raises(NmapOptionError, match="proxychains4") as exc:
        check_server_prerequisites()
    assert "apt-get install" in str(exc.value)


def test_prerequisites_name_every_missing_binary(monkeypatch):
    monkeypatch.setattr(
        nmap_run.shutil, "which", _which_missing("nmap", "proxychains4")
    )
    with pytest.raises(NmapOptionError) as exc:
        check_server_prerequisites()
    msg = str(exc.value)
    assert "nmap" in msg
    assert "proxychains4" in msg
    assert "apt-get install" in msg


def test_required_binaries_are_nmap_and_proxychains():
    assert set(REQUIRED_BINARIES) == {"nmap", "proxychains4"}
