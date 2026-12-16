# Contributing to simaptic-pack-agent-c

The Empire C agent (cpire) and its `multi/c_exe` stager, as an Empire plugin pack.

- The plugin root is `pack/`; a release archives its contents. `pack/plugin.py`
  registers the agent type and the stager from `on_load`; the C sources are under
  `pack/cpire/` and are kept byte-identical to simaptic-ce `sponsors-main`
  unless a change is made on purpose.
- Tests run inside Empire's environment against an Empire checkout:
  `EMPIRE=<empire checkout> scripts/test.sh [paths] [--runslow] [-v]`. Never call
  pytest directly. `--runslow` adds the real compile tests, which need the system
  packages in the [README](README.md#system-dependencies); set `CI=true` to make a
  missing toolchain fail the run instead of skipping it.
- Lint with `pre-commit run --all-files` (ruff, ruff-format, yamlfmt and the file
  hygiene hooks) and `yamlfmt -lint .`.
- CI is `.github/workflows/ci.yml`: a `lint` job and a `test` job. There is no
  `pack.yml` call yet, because `simaptic-pack-ci` does not support plugin packs.
- To release, follow the checklist in the [README](README.md#release-checklist).
