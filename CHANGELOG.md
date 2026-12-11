# Changelog

All notable changes to this pack are documented here.

## [1.0.0]

- Initial release: the `tool-nmap` plugin runs nmap on the Empire server
  through a chosen agent's SOCKS v2 proxy (TCP-connect only), admin-gated,
  with a dead-proxy guard that fails a scan whose traffic never reached the
  target.
