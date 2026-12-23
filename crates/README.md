# crates/

The workspace has four crates. Only `vme-engine` and `vme-verifier`
ship binaries; `vme-bench` and `vme-fuzz` are tools for measuring and
testing them.

| Crate | Directory | Ships | Depends on |
|---|---|---|---|
| `vme-engine` | `engine/` | `vme` | ed25519-dalek, sha2, zeroize |
| `vme-verifier` | `verifier/` | `vme-verify` | vme-engine, ed25519-dalek |
| `vme-bench` | `bench/` | nothing | vme-engine, vme-verifier, ed25519-dalek |
| `vme-fuzz` | `fuzz/` | nothing | vme-engine, vme-verifier |

## vme-engine

The matching engine and everything that makes its results checkable.

- **Matching:** the order book, price-time priority, order types, the
  speed bump, self-trade prevention, and fills that are confirmed, then
  finalized or rolled back. The engine reads no clock and uses no
  randomness: its output depends only on its input log.
- **Signed inputs:** the key registry, Ed25519 checks on every order and
  cancel, and replay protection.
- **Logs and proofs:** the binary file formats (specified at the top of
  `src/codec.rs` and `src/leaf.rs`), the hash chain over both logs, the
  Merkle tree over the state, signed commits and proofs.
- **`vme` CLI:** `replay` a log (and sign its commits), `prove` that a
  leaf is or is not under a commit, `check-proof`, and `sim-measure`.
- **`examples/sample_log.rs`:** writes a small sample log and its commit
  logs, signed with test-only keys.

## vme-verifier

An independent check of a published log. `vme-verify` replays the input
log from scratch and fails if anything does not match: the output log,
the signed commits, the roots, or the auditor.

- **`src/audit.rs`:** the auditor, a separate model of the market rules.
  It rebuilds the market from the output events alone and checks every
  event against its own model, so it catches engine bugs where the two
  disagree.
- **`tests/randomized.rs`:** the property tests. They generate random
  logs, mutate them and check the invariants and the verifier's verdicts.

## vme-bench

Times the engine on a seeded synthetic workload: each input kind, the
signature check, the commit root against state size, and whole-log
throughput. `scripts/bench.sh` runs it, writes `results/*.csv` and
generates `docs/benchmarks.md` from them. It signs with the test-only
keys behind its own feature, which a normal build never turns on.

## vme-fuzz

The fuzz checks: `decode`, `replay_bytes` and `ops`, each a function that
takes arbitrary bytes and asserts what must hold. It builds on stable
Rust, so `scripts/check.sh` lints and unit-tests it. The nightly
cargo-fuzz package in the repository's root `fuzz/` folder only wraps
these functions for libFuzzer (`scripts/fuzz.sh`).
