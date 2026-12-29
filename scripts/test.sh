#!/usr/bin/env bash
# Runs every test of this repository that needs no source, no network and no compiler for macOS. What
# is built is checked by `build.py check`.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

for test in tests/*_test.py; do
    echo "$test"
    uv run --no-project python "$test"
done
