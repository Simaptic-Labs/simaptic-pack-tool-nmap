# Changelog

All notable changes to this pack are documented here.

## [1.1.0]

- Compatibility with Simaptic CE's beacon-based plugin API. The core renamed
  its agent concept to "beacon": `ToolRunnerService.run` / `BasePlugin.run_tool`
  now take `beacon=` (not `agent=`), the beacon lookup service moved to
  `main_menu.beaconsv2`, and `agent_supports_socks` became
  `beacon_supports_socks`. `execute` is ported to all of these; on an older
  core the plugin still refuses to load with a clear message.
- **Breaking:** the execution option `Agent` is renamed to `Beacon` (the beacon
  whose SOCKS proxy the scan routes through). Update any saved option state.
- Rename framework references throughout (code, tests, README) from Empire to
  Simaptic CE.
- The message for a core that is too old asks for Simaptic CE 1.0.0. It named
  8.0.0, an Empire version.

## [1.0.1]

- Preflight the server's system binaries before launching a scan: if `nmap`
  or `proxychains4` is not on PATH, `execute` now fails fast with a message
  naming the missing binary and the install hint
  (`sudo apt-get install -y nmap proxychains4`), instead of a raw
  `FileNotFoundError` or an opaque proxychains error from the background run.
- README: call out that this pack bundles no `tool_environment` and document
  the system-package prerequisites explicitly.

## [1.0.0]

- Initial release: the `tool-nmap` plugin runs nmap on the Empire server
  through a chosen agent's SOCKS v2 proxy (TCP-connect only), admin-gated,
  with a dead-proxy guard that fails a scan whose traffic never reached the
  target.
