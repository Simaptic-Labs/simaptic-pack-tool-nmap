#!/usr/bin/env bash
# Run the pack's tests inside Simaptic's environment.
# Requires SIMAPTIC_CE: path to a simaptic-ce checkout.
set -euo pipefail

: "${SIMAPTIC_CE:?set SIMAPTIC_CE to a simaptic-ce checkout}"
SIMAPTIC_CE="$(cd "$SIMAPTIC_CE" && pwd)"  # may be relative to the caller
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$R"

# core is a uv project under server/; use its virtualenv directly.
PY="$SIMAPTIC_CE/server/.venv/bin/python"
[ -x "$PY" ] || { echo "no $PY; run 'uv sync --locked' in $SIMAPTIC_CE/server" >&2; exit 1; }

# Simaptic's conftest changes directory, which breaks relative paths in xdist
# workers (they collect nothing), so pass test paths as absolute paths.
args=()
has_path=0
for a in "$@"; do
  if [ -e "${a%%::*}" ]; then
    case "$a" in /*) args+=("$a") ;; *) args+=("$R/$a") ;; esac
    has_path=1
  else
    args+=("$a")
  fi
done
# Default to the whole suite when no path argument is given.
if [ "$has_path" -eq 0 ]; then
  args+=("$R/tests")
fi
set -- "${args[@]}"

DATABASE_USE=sqlite \
  TEST_MODE=true \
  XDG_DATA_HOME="$R/.scratch/xdg/data" \
  XDG_CACHE_HOME="$R/.scratch/xdg/cache" \
  XDG_CONFIG_HOME="$R/.scratch/xdg/config" \
  exec "$PY" -m pytest -p no:cacheprovider -n auto --dist=loadfile --rootdir "$R" "$@"
