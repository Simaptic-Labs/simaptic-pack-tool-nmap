"""Pure helpers for the nmap tool plugin: building the argv and detecting a
dead proxy from the run's output. Kept free of Simaptic imports so they can be
unit-tested on their own."""

import re
import shlex
import shutil

# System binaries this pack shells out to on the server. It bundles no
# tool_environment, so these must already be installed (e.g. via
# ``sudo apt-get install -y nmap proxychains4``). ``proxychains4`` is the
# executable the runner invokes nmap under to force traffic through the proxy.
REQUIRED_BINARIES = ("nmap", "proxychains4")

_INSTALL_HINT = "sudo apt-get install -y nmap proxychains4"

# Scan profiles map a friendly name to nmap flags. Every scan is forced to
# TCP-connect (-sT) with no host discovery (-Pn) by the plugin, because that
# is all that works through a SOCKS proxy via proxychains; these profiles only
# tune timing and what else nmap does once connected.
SCAN_PROFILES: dict[str, list[str]] = {
    "quick": ["-T4", "--top-ports", "100"],
    "top-ports": ["-T4", "--top-ports", "1000"],
    "full": ["-T4", "-p-"],
    "service": ["-T4", "-sV", "--top-ports", "1000"],
}

DEFAULT_PROFILE = "top-ports"

# proxychains-ng prints its per-connection chain outcome to stderr (which the
# runner merges into the task output). When it cannot reach the local SOCKS
# bridge at all, the denial lands right after the FIRST (proxy) hop, which the
# chain marks with a single `-<>-`:
#   |S-chain|-<>-127.0.0.1:41923-<--denied
# A reachable proxy whose *target* refused instead shows a later `-<><>-` hop:
#   |S-chain|-<>-127.0.0.1:41923-<><>-10.0.0.5:445-<--denied
# Anchoring to the `-<>-` proxy hop flags a dead bridge without mistaking a
# legitimate closed port for one — even when the target itself is 127.0.0.1
# (a loopback-pivot scan), whose denial lands on a `-<><>-` target hop.
_PROXY_HOP_DENIED = re.compile(r"-<>-127\.0\.0\.1:\d+-<--")


class NmapOptionError(Exception):
    """A supplied nmap option was invalid."""


def check_server_prerequisites() -> None:
    """Fail fast if the system binaries this pack needs are not on the server's
    PATH. Raises :class:`NmapOptionError` naming every missing binary and how
    to install it, instead of letting the run die later with a raw
    ``FileNotFoundError`` or an opaque proxychains message."""
    missing = [name for name in REQUIRED_BINARIES if shutil.which(name) is None]
    if not missing:
        return
    noun = "binaries are" if len(missing) > 1 else "binary is"
    raise NmapOptionError(
        f"required {noun} not installed on the Simaptic server (not found on "
        f"PATH): {', '.join(missing)}. This pack runs the system binaries and "
        f"bundles no tool_environment; install them with: {_INSTALL_HINT}"
    )


# nmap options that send traffic proxychains cannot carry — raw-packet scan
# types, OS detection, aggressive mode, and host-discovery probes all bypass
# the libc connect() shim and egress the server's real NIC, leaking outside
# the proxy. Refused in ExtraArgs so the TCP-connect guarantee actually holds.
_RAW_SCAN_FLAGS = frozenset(
    {
        "-sS",
        "-sU",
        "-sN",
        "-sF",
        "-sX",
        "-sA",
        "-sW",
        "-sM",
        "-sY",
        "-sZ",
        "-sO",
        "-sI",
    }
)


def _leaks_outside_proxy(token: str) -> bool:
    if token in _RAW_SCAN_FLAGS or token in {"-O", "-A", "--traceroute"}:
        return True
    if token.startswith("--osscan"):
        return True
    # Host-discovery probes (-PS/-PA/-PU/-PY/-PE/-PP/-PM/-PO/-PR), with or
    # without an attached port list. -Pn (disable discovery) is what we force.
    return token.startswith("-P") and token != "-Pn"  # noqa: S105


def build_nmap_argv(
    targets: str,
    *,
    ports: str = "",
    profile: str = DEFAULT_PROFILE,
    extra_args: str = "",
) -> list[str]:
    """Build the nmap argv (without the executable). Always TCP-connect and
    no-ping, since that is all proxychains can carry. ``targets`` is a
    whitespace-separated list; ``extra_args`` is tokenised with ``shlex``."""
    target_list = targets.split()
    if not target_list:
        raise NmapOptionError("at least one target is required")
    if profile not in SCAN_PROFILES:
        raise NmapOptionError(
            f"unknown scan profile {profile!r}; choose one of "
            f"{', '.join(sorted(SCAN_PROFILES))}"
        )

    argv = ["-sT", "-Pn", *SCAN_PROFILES[profile]]
    if ports.strip():
        argv += ["-p", ports.strip()]
    if extra_args.strip():
        try:
            extra = shlex.split(extra_args)
        except ValueError as e:
            raise NmapOptionError(f"could not parse extra args: {e}") from e
        for token in extra:
            if _leaks_outside_proxy(token):
                raise NmapOptionError(
                    f"{token!r} cannot be used: it sends traffic the SOCKS "
                    f"proxy cannot carry, which would leak outside the proxy"
                )
        argv += extra
    argv += target_list
    return argv


def proxy_failure_reason(output: str) -> str | None:
    """Return a reason when the output shows proxychains could not reach the
    beacon's SOCKS bridge (so the scan results are meaningless), else None."""
    if _PROXY_HOP_DENIED.search(output):
        return (
            "no working proxy: proxychains could not reach the beacon's SOCKS "
            "bridge, so the scan never touched the target and its results are "
            "meaningless"
        )
    return None
