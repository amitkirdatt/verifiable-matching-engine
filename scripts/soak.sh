#!/usr/bin/env bash
# Long randomized-input run with fresh seeds, release build.
# Usage: scripts/soak.sh [cases-per-property=50000] [time-limit-seconds=1800]
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
mkdir -p out
cases="${1:-50000}"
limit="${2:-1800}"
[[ "$cases" =~ ^[0-9]+$ && "$limit" =~ ^[0-9]+$ ]] || { echo "usage: $0 [cases] [seconds]"; exit 2; }
log="out/soak-${cases}.log"

if ! command -v cargo >/dev/null 2>&1; then
  echo "FAIL: cargo not found. Install Rust via rustup (see README 'Build')."
  exit 2
fi

# Build first so the time limit covers only the test run.
if ! cargo test --release -p vme-verifier --test randomized --no-run >"$log" 2>&1; then
  echo "FAIL  build (see ${log})"; exit 1
fi

start=$(date +%s)
PROPTEST_CASES="$cases" cargo test --release -p vme-verifier --test randomized >>"$log" 2>&1 &
pid=$!
# Watchdog: a hang is a failure. It kills cargo's test binary, then cargo.
# Its output goes nowhere, so an orphaned sleep cannot hold a caller's pipe open.
( sleep "$limit" && { pkill -9 -P "$pid"; kill -9 "$pid" 2>/dev/null && echo "TIMEOUT after ${limit}s" >>"$log"; } ) >/dev/null 2>&1 &
dog=$!
wait "$pid"; status=$?
kill "$dog" 2>/dev/null; wait "$dog" 2>/dev/null
secs=$(( $(date +%s) - start ))

if grep -q '^TIMEOUT' "$log"; then
  echo "FAIL  timed out after ${limit}s: possible hang (see ${log})"
  status=1
elif [ $status -eq 0 ]; then
  echo "PASS  ${cases} cases per property in ${secs}s (log: ${log})"
else
  echo "FAIL  after ${secs}s (see ${log}). Failing cases are saved in"
  echo "      crates/verifier/tests/proptest-regressions/ and re-run first next time."
  grep -E 'panicked at|minimal failing input' "$log" | sort -u | head -n 5
fi

# Determinism across processes: replay the sample log in two separate vme
# runs and compare the output files byte for byte.
if cargo run -q --release --example sample_log --features test-keys -- out/soak-sample.vmei out/soak-sample >>"$log" 2>&1 \
  && cargo run -q --release --bin vme -- replay out/soak-sample.vmei out/soak-a.vmeo >>"$log" 2>&1 \
  && cargo run -q --release --bin vme -- replay out/soak-sample.vmei out/soak-b.vmeo >>"$log" 2>&1 \
  && cmp -s out/soak-a.vmeo out/soak-b.vmeo; then
  echo "PASS  two separate vme processes gave identical output"
else
  echo "FAIL  cross-process replay differs or failed (see ${log})"; status=1
fi

# The verifier binary: two honest signer logs pass (exit 0); a flipped bit
# in one signature of signer 1's log fails (exit 1).
perl -0777 -pe 'substr($_, -1, 1) = chr(ord(substr($_, -1, 1)) ^ 1)' \
  out/soak-sample-signer1.vmec > out/soak-tampered.vmec
cargo run -q --release --bin vme-verify -- out/soak-sample.vmei out/soak-sample-signer0.vmec \
  out/soak-sample-signer1.vmec \
  --no-pin --output out/soak-a.vmeo >>"$log" 2>&1; honest=$?
cargo run -q --release --bin vme-verify -- out/soak-sample.vmei out/soak-sample-signer0.vmec \
  out/soak-tampered.vmec \
  --no-pin --output out/soak-a.vmeo >>"$log" 2>&1; tampered=$?
if [ "$honest" -eq 0 ] && [ "$tampered" -eq 1 ]; then
  echo "PASS  vme-verify accepts the honest logs and rejects a tampered signature"
else
  echo "FAIL  vme-verify exit ${honest} on honest logs, ${tampered} on tampered (want 0, 1; see ${log})"; status=1
fi

# Pinned TEST-ONLY sample keys and the SIMULATED allow-list: with every
# quote two signers pass (exit 0); with one quote left it fails (exit 1).
pin=43675d1452228913f7dfbe5c7554dd17240a574bf96a00bb631c009834d6ab11,43978b7578faf6637796d9d16a5837bb747363e9d600afc3c9a61a0073741577,da3070680690bd7d785c7ca4bbdf239449cf1f2a4cb6237f89cff53f06aca341
vendor=2d4a89c2676cd0731178f6695d7b9a8dda2be272941ce9ccd0c37ab2fa544aeb
perl -0777 -pe 'substr($_, 5, 1) = chr(1); $_ = substr($_, 0, 6 + 128)' \
  out/soak-sample.vmeq > out/soak-one-quote.vmeq
cargo run -q --release --bin vme-verify -- out/soak-sample.vmei out/soak-sample-signer0.vmec \
  out/soak-sample-signer1.vmec --signers "$pin" --sim-quotes out/soak-sample.vmeq \
  --sim-allow-list out/soak-sample-allow.txt --sim-vendor-key "$vendor" >>"$log" 2>&1; sim_ok=$?
cargo run -q --release --bin vme-verify -- out/soak-sample.vmei out/soak-sample-signer0.vmec \
  out/soak-sample-signer1.vmec --signers "$pin" --sim-quotes out/soak-one-quote.vmeq \
  --sim-allow-list out/soak-sample-allow.txt --sim-vendor-key "$vendor" >>"$log" 2>&1; sim_short=$?
if [ "$sim_ok" -eq 0 ] && [ "$sim_short" -eq 1 ]; then
  echo "PASS  vme-verify with pinned keys and the SIMULATED allow-list: all quotes pass, one quote fails"
else
  echo "FAIL  vme-verify --signers --sim-*: exit ${sim_ok} with all quotes, ${sim_short} with one (want 0, 1; see ${log})"; status=1
fi

[ -f out/randomized-coverage.txt ] && tr -d '\n' < out/randomized-coverage.txt | tr -s ' ' && echo
echo "target/: $(du -sh target | awk '{print $1}')"
exit $status
