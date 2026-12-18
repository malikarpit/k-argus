#!/usr/bin/env bash
# K-ARGUS Presentation Director — compatibility launcher
# The original packs are preserved; all entrypoints now share one local suite.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
if ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "Python 3.10+ is required." >&2
  exit 2
fi
SUITE="$HERE/../Display_unit/backend/app.py"
ACTION="${1:-start}"
if [ "$#" -gt 0 ]; then shift; fi
case "$ACTION" in
  help) exec "$PYTHON" "$SUITE" --help ;;
  *) exec "$PYTHON" "$SUITE" "$ACTION" "$@" ;;
esac
