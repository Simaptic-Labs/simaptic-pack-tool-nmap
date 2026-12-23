from typing import override

from simaptic.server.core.beacon_types import beacon_supports_socks
from simaptic.server.core.exceptions import PluginValidationException
from simaptic.server.core.plugins import BasePlugin

from .nmap_run import (
    DEFAULT_PROFILE,
    SCAN_PROFILES,
    NmapOptionError,
    build_nmap_argv,
    check_server_prerequisites,
    proxy_failure_reason,
)

REQUIRED_SIMAPTIC = "8.0.0"

# Core features this plugin needs, as dotted attribute paths on the plugin.
# Checked by name so an older Simaptic CE (no server tool runner) gets one
# clear message instead of an AttributeError at execute time.
_REQUIRED_FEATURES = ("run_tool", "main_menu.toolrunnerv2", "main_menu.beaconsv2")


def missing_core_features(plugin) -> list[str]:
    missing = []
    for dotted in _REQUIRED_FEATURES:
        obj = plugin
        for part in dotted.split("."):
            obj = getattr(obj, part, None)
            if obj is None:
                missing.append(dotted)
                break
    return missing


class Plugin(BasePlugin):
    # Running a scanner on the server is an admin action; gate execute + stop.
    privileged_execution = True

    @override
    def on_load(self, db):
        if missing := missing_core_features(self):
            raise RuntimeError(
                f"tool-nmap requires Simaptic CE {REQUIRED_SIMAPTIC} or later "
                f"(server tool runner); this Simaptic CE is missing: "
                f"{', '.join(missing)}"
            )
        self.execution_options = {
            "Beacon": {
                "Description": "Beacon whose SOCKS proxy the scan is routed "
                "through (name or session ID).",
                "Required": True,
                "Value": "",
            },
            "Targets": {
                "Description": "Whitespace-separated target IPs/CIDRs. Use IPs, "
                "not names, unless the beacon does DNS over SOCKS "
                "(see ProxyDNS).",
                "Required": True,
                "Value": "",
            },
            "ScanProfile": {
                "Description": "Scan profile: "
                + ", ".join(sorted(SCAN_PROFILES))
                + ".",
                "Required": True,
                "Value": DEFAULT_PROFILE,
                "SuggestedValues": sorted(SCAN_PROFILES),
                "Strict": True,
            },
            "Ports": {
                "Description": "Optional nmap -p port spec (e.g. 22,80,443 or "
                "1-1024). Overrides the profile's port selection.",
                "Required": False,
                "Value": "",
            },
            "ExtraArgs": {
                "Description": "Extra nmap flags, shell-tokenised (e.g. "
                "'--script banner -sV'). TCP-connect (-sT -Pn) is always "
                "forced regardless.",
                "Required": False,
                "Value": "",
            },
            "ProxyDNS": {
                "Description": "Resolve target names through the proxy. Off by "
                "default (IP targets); needs a beacon that does "
                "DNS over SOCKS.",
                "Required": True,
                "Value": "False",
                "SuggestedValues": ["True", "False"],
                "Strict": True,
            },
        }
        super().on_load(db)

    @override
    def execute(self, command, **kwargs):
        db = kwargs["db"]
        user = kwargs.get("user")

        beacon = self._resolve_beacon(db, (command.get("Beacon") or "").strip())
        try:
            # Preflight the system binaries before building a run: no bundled
            # tool_environment, so a missing nmap/proxychains4 must fail here
            # with an install hint, not as a raw error from the background run.
            check_server_prerequisites()
            argv = build_nmap_argv(
                command.get("Targets") or "",
                ports=command.get("Ports") or "",
                profile=(command.get("ScanProfile") or DEFAULT_PROFILE).strip(),
                extra_args=command.get("ExtraArgs") or "",
            )
        except NmapOptionError as e:
            raise PluginValidationException(str(e)) from e

        proxy_dns = (command.get("ProxyDNS") or "False").strip().lower() == "true"
        task = self.run_tool(
            db,
            beacon=beacon,
            argv=argv,
            executable="nmap",
            user=user,
            task_name="nmap",
            proxy_dns=proxy_dns,
            result_check=proxy_failure_reason,
        )
        return f"nmap started as task {task.id} on beacon {beacon.name}"

    def _resolve_beacon(self, db, value: str):
        if not value:
            raise PluginValidationException("a Beacon is required")
        beacons = self.main_menu.beaconsv2
        beacon = beacons.get_by_id(db, value) or beacons.get_by_name(db, value)
        if beacon is None:
            raise PluginValidationException(f"no beacon {value!r}")
        # The runner also enforces this, but catching it here turns a bad
        # choice into a clean 400 instead of a 500 from the background run.
        if not beacon_supports_socks(self.main_menu, beacon.language):
            raise PluginValidationException(
                f"beacon {value!r} (language {beacon.language!r}) has no inline "
                f"SOCKS proxy to route the scan through"
            )
        return beacon
