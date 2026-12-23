#!/usr/bin/env bash
# Local check: fmt, clippy, tests, disk budget. Full output goes to
# out/check-*.log (out/$CHECK_TAG-*.log if CHECK_TAG is set).
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
mkdir -p out

if ! command -v cargo >/dev/null 2>&1; then
  echo "FAIL: cargo not found. Install Rust stable via rustup (see README 'Build')."
  exit 2
fi

status=0
run() {
  local name="$1"; shift
  local log="out/${CHECK_TAG:-check}-${name}.log"
  if "$@" >"$log" 2>&1; then
    echo "PASS  ${name}"
  else
    echo "FAIL  ${name}  (see ${log}; last lines below)"
    tail -n 15 "$log"
    status=1
  fi
}

run fmt    cargo fmt --all -- --check
run clippy cargo clippy --workspace --all-targets -- -D warnings
# Clippy again without dev-dependencies, so the test-keys feature is off.
run clippy-ship cargo clippy --workspace --lib --bins -- -D warnings
# A normal workspace build must not turn on the engine's test-keys feature.
run ship-features scripts/no_test_keys_in_ship.sh
# Fixed seed; scripts/soak.sh uses fresh random seeds.
run test   env PROPTEST_RNG_SEED="${PROPTEST_RNG_SEED:-20261216}" cargo test --workspace

# Test count summary from the log, not the whole log.
if grep -qE '^test result:' out/${CHECK_TAG:-check}-test.log; then
  grep -E '^test result:' out/${CHECK_TAG:-check}-test.log | awk '{p+=$4; f+=$6} END {printf "tests: %d passed, %d failed\n", p, f}'
else
  echo "tests: no test results (build failed?)"
fi

# Warn when target/ passes 1.5 GB.
if [ -d target ]; then
  size_kb=$(du -sk target | awk '{print $1}')
  echo "target/: $(du -sh target | awk '{print $1}')"
  if [ "$size_kb" -gt 1572864 ]; then
    echo "WARN: target/ exceeds 1.5 GB. Run: cargo clean"
  fi
fi
if [ -d fuzz/target ]; then
  echo "fuzz/target/: $(du -sh fuzz/target | awk '{print $1}') (scripts/fuzz.sh)"
fi

exit $status
