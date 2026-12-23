#!/usr/bin/env bash
# Runs the benchmarks into a fresh out/ dir, then replaces results/ and
# docs/benchmarks.md. --quick: small run into out/bench-quick/ only.
set -u
cd "$(dirname "$0")/.." || exit 2
mkdir -p out
log=out/bench.log
: > "$log"

if [ "${1:-}" = "--quick" ]; then
  dir=out/bench-quick; quick=--quick
else
  dir=out/bench-run; quick=
fi
rm -rf "$dir"
mkdir -p "$dir"

machine="$(uname -sm)"
if command -v sysctl >/dev/null 2>&1; then
  cpu="$(sysctl -n machdep.cpu.brand_string 2>/dev/null)"
  cores="$(sysctl -n hw.ncpu 2>/dev/null)"
  mem="$(sysctl -n hw.memsize 2>/dev/null)"
  [ -n "$cpu" ] && machine="$machine, $cpu, $cores logical CPUs, $((mem / 1073741824)) GiB"
fi

# The bench's test-keys feature lets it sign with the TEST ONLY keys.
bench() { cargo run -q --release -p vme-bench --features test-keys -- "$@"; }

if ! cargo build -q --release -p vme-bench --features test-keys >>"$log" 2>&1; then
  echo "FAIL  release build (see $log)"; exit 2
fi
start=$(date +%s)
if ! bench run "$dir" $quick \
    --meta "date (UTC): $(date -u +%Y-%m-%d)" \
    --meta "rustc: $(rustc -V)" \
    --meta "machine: $machine" >>"$log" 2>&1; then
  echo "FAIL  vme-bench run (see $log)"; tail -n 3 "$log"; exit 1
fi
echo "PASS  vme-bench run in $(( $(date +%s) - start ))s"
grep -E 'inputs/s' "$log" | sed 's/^/      /'

if ! bench report "$dir" > "$dir/benchmarks.md" 2>>"$log"; then
  echo "FAIL  report (see $log)"; tail -n 1 "$log"; exit 1
fi
if [ -z "$quick" ]; then
  mkdir -p results
  for f in apply_latency.csv apply_split.csv signature.csv commit.csv throughput.csv; do
    mv "$dir/$f" "results/$f" || { echo "FAIL  move $f into results/"; exit 2; }
  done
  # Regenerate the report from the files where they now live.
  if bench report results > "$dir/benchmarks.md" 2>>"$log" \
      && mv "$dir/benchmarks.md" docs/benchmarks.md; then
    echo "PASS  results/ updated; docs/benchmarks.md generated from it"
  else
    echo "FAIL  report from results/ (see $log)"; exit 1
  fi
else
  echo "PASS  report in $dir/benchmarks.md (docs untouched)"
fi
echo "target/: $(du -sh target | awk '{print $1}')"
