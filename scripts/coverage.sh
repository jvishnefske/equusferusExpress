#!/usr/bin/env bash
# Line coverage of the server's own code, from the unit and router tests and
# the end-to-end run together, held to a floor.
#
#   scripts/coverage.sh <floor percent> [lcov output path]
#
# Needs cargo-llvm-cov and what tests/e2e/run.sh needs. Test-only files
# (the test kit and the contract tests) are left out of the count; nothing
# of the server is. The floor only goes up: when the measured value rises,
# raise COVERAGE_FLOOR in .github/workflows/build.yml to its whole part.
# With an lcov path, the same counts are also written there (for SonarCloud).
set -euo pipefail
floor="${1:?usage: scripts/coverage.sh <floor percent> [lcov output path]}"
lcov="${2:-}"
cd "$(dirname "$0")/.."

# Instrumented builds in the usual target directory: the end-to-end run
# starts target/debug/equus-express, and its counters join the tests'.
eval "$(cargo llvm-cov show-env --export-prefix)"
cargo llvm-cov clean --workspace
cargo test --locked
tests/e2e/run.sh
test_only='(^|/)(testkit|console_tests|fleet_tests)\.rs$'
cargo llvm-cov report --summary-only --fail-under-lines "$floor" \
  --ignore-filename-regex "$test_only"
if [[ -n "$lcov" ]]; then
  # SonarCloud also treats the traceability check (src/trace.rs, a test module) as test code.
  cargo llvm-cov report --lcov --output-path "$lcov" \
    --ignore-filename-regex '(^|/)(testkit|console_tests|fleet_tests|trace)\.rs$'
fi
