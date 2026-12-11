#!/usr/bin/env bash
# Run the pack's tests inside Empire's environment.
# Requires EMPIRE: path to an Empire core checkout.
set -euo pipefail

: "${EMPIRE:?set EMPIRE to the Empire core checkout}"
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$R"

# Resolve Empire's interpreter now, under the caller's environment: the XDG
# redirect below would point poetry at a different (empty) virtualenv dir.
if [ -x "$EMPIRE/.venv/bin/python" ]; then
  PY="$EMPIRE/.venv/bin/python"
else
  venv="$(poetry -C "$EMPIRE" env info --path)" \
    || { echo "no poetry virtualenv for $EMPIRE; run 'poetry -C $EMPIRE install'" >&2; exit 1; }
  PY="$venv/bin/python"
fi

# Empire's conftest changes directory, which breaks relative paths in xdist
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
