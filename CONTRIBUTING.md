# Contributing to simaptic-pack-tool-nmap

A Simaptic plugin pack that runs nmap on the server, through a beacon's SOCKS proxy.

- The plugin root is `pack/`; a release archives its contents. The plugin is
  `pack/plugin.py`.
- Tests run in Simaptic's environment, against a `simaptic-ce` checkout installed
  with `uv sync --locked` in its `server/` folder:
  `SIMAPTIC_CE=<simaptic-ce> scripts/test.sh [paths] [--runslow] [-v]`. Don't call
  pytest directly.
- Lint with `pre-commit run --all-files`.
- CI (`.github/workflows/ci.yml`) runs the shared checks of
  `Simaptic-Labs/simaptic-pack-ci` by its `v1` tag, plus a `lint` and a `test` job.
- To release: raise `version` in `pack/plugin.yaml`, add a `## [X.Y.Z]` section to
  `CHANGELOG.md`, merge, then tag `vX.Y.Z`. The release workflow packages the
  archive, uploads it to a GitHub release and opens the registry PR, which merges
  only after a maintainer approves it.
