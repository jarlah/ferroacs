#!/usr/bin/env bash
# Runs the workspace tests with coverage and fails below the required line coverage.
# Needs the same database as the tests. Extra arguments go to `cargo llvm-cov nextest`.
set -euo pipefail

# Percent of lines. Raise it as coverage grows.
MIN_LINE_COVERAGE=72

# Generated code (`just proto`) does not count.
exec cargo llvm-cov nextest --workspace --no-fail-fast \
  --ignore-filename-regex 'ferroacs-usp/src/generated/' \
  --fail-under-lines "$MIN_LINE_COVERAGE" \
  "$@"
