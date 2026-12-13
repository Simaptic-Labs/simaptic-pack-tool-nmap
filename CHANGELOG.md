# Changelog

All notable changes to this pack are documented here.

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
