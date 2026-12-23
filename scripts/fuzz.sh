#!/usr/bin/env bash
# Coverage-guided fuzzing with cargo-fuzz on nightly, outside the stable
# build. Usage: scripts/fuzz.sh [decode|replay_bytes|ops|all] [seconds=60]
# FUZZ_TOOLCHAIN picks the toolchain (default: nightly).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
want="${1:-all}"
secs="${2:-60}"
tc="${FUZZ_TOOLCHAIN:-nightly}"
usage="usage: $0 [decode|replay_bytes|ops|all] [seconds]"
case "$want" in decode|replay_bytes|ops|all) ;; *) echo "$usage"; exit 2;; esac
[[ "$secs" =~ ^[0-9]+$ ]] || { echo "$usage"; exit 2; }
if ! cargo "+$tc" fuzz --version >/dev/null 2>&1; then
  echo "FAIL: needs $tc Rust and cargo-fuzz. One-time setup, with network:"
  echo "  rustup toolchain install $tc"
  echo "  cargo install cargo-fuzz"
  echo "  (cd fuzz && cargo +$tc fetch)"
  exit 2
fi
mkdir -p out
# Seed the log targets with the sample log, so they start past the header.
for t in decode replay_bytes; do
  if [ ! -d "fuzz/corpus/$t" ]; then
    mkdir -p "fuzz/corpus/$t"
    if [ ! -f out/sample.vmei ]; then
      cargo run -q --offline -p vme-engine --example sample_log --features test-keys -- \
        out/sample.vmei out/sample >> out/fuzz-seed.log 2>&1
    fi
    cp out/sample.vmei out/sample.vmeo "fuzz/corpus/$t/" 2>/dev/null || true
  fi
done
status=0
for t in decode replay_bytes ops; do
  [ "$want" = all ] || [ "$want" = "$t" ] || continue
  log="out/fuzz-$t.log"
  if CARGO_NET_OFFLINE=true cargo "+$tc" fuzz run "$t" -- -max_total_time="$secs" > "$log" 2>&1; then
    echo "PASS  $t: $(grep -E '^Done [0-9]+ runs' "$log" | tail -n 1)"
  else
    echo "FAIL  $t (see $log; crash inputs in fuzz/artifacts/$t/)"; status=1
  fi
done
size_kb=$(du -sk fuzz/target 2>/dev/null | awk '{print $1}')
echo "fuzz/target/: $((${size_kb:-0} / 1024)) MB"
if [ "${size_kb:-0}" -gt 1048576 ]; then
  echo "WARN: fuzz/target/ exceeds 1 GB. Run: rm -rf fuzz/target"
fi
exit $status
