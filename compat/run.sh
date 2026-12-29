#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export MSGBOARD_BIN="${MSGBOARD_BIN:-$ROOT/target/debug/msgboard}"
if [ ! -x "$MSGBOARD_BIN" ]; then
    echo "Build msgboard with cargo build --locked or set MSGBOARD_BIN to the executable path." >&2
    exit 1
fi
export PYTHONPATH="$ROOT/compat${PYTHONPATH:+:$PYTHONPATH}"
cd "${MSGBOARD_UPSTREAM:-$ROOT/../upstream}"
if [ ! -x .venv/bin/python ]; then
    echo "Set up the upstream test environment as described in compat/README.md." >&2
    exit 1
fi
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
unset ALL_PROXY all_proxy
exec .venv/bin/python -m pytest -p rust_board "$@"
