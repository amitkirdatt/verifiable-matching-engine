# verifiable-matching-engine

## Summary

A limit-order-book matching engine in Rust whose results anyone can
check by replaying its signed input log. It follows the author's reading
of the public tPlus docs. A learning and portfolio project: not
production software, not affiliated with any exchange, no TEE or real
security guarantees.

**Why it matters for a venue.** Users do not have to trust the operator's
word about a fill:

- Every order and cancel is signed by its account, so the operator cannot
  invent, alter or replay one.
- The engine is deterministic: the same log always gives byte-identical
  output, so anyone can recompute the results.
- At every checkpoint, 2 of 3 independent signers sign a Merkle root over
  the whole state. A user can prove that their balance, order or fill is,
  or is not, under a signed root.
- An independent verifier replays the log from scratch and checks every
  event, every root and every signature.

**Try it in two minutes** (after installing Rust):

```
mkdir -p out
cargo run -q --example sample_log --features test-keys -- out/sample.vmei out/sample
cargo run -q --bin vme -- replay out/sample.vmei out/sample.vmeo --text out/sample.txt
cargo run -q --bin vme-verify -- out/sample.vmei out/sample-signer0.vmec \
  out/sample-signer1.vmec --output out/sample.vmeo --no-pin
```

This writes a small signed sample market, replays it into a readable
list of events (`out/sample.txt`), and verifies it. [Run a
replay](#run-a-replay) has the full tour, including proofs.

**Three design decisions worth a look:**

1. *Signature checks are part of the replayed rules.* Which inputs were
   accepted is part of what a replay proves, so the engine verifies every
   signed order and cancel inside its deterministic loop, not in a
   gateway in front of it.
2. *The verifier does not trust the engine.* `vme-verify` runs an
   independent auditor that rebuilds the market from the output events
   alone and checks every event. It also encodes the signed messages
   itself rather than calling the engine's encoder.
3. *Fills are confirmed, then finalized or rolled back one by one,* as
   the tPlus docs describe. A rollback reverses that fill's balances
   exactly; with the maker at fault the maker's order is cancelled and
   the taker matched again.

**How correctness is checked:** lints ban floats, clock reads and
randomly ordered hash maps; the auditor checks the invariants after every
event of every randomized log; malformed and hostile bytes are fuzzed;
and a mutation script plants 159 known bugs, all of which the tests
catch.

**Where to start reading:**

- [crates/engine/src/engine.rs](crates/engine/src/engine.rs):
  `apply_checked` and `match_taker`, the matching rules.
- [crates/verifier/src/audit.rs](crates/verifier/src/audit.rs): the
  independent model.
- [Where the tPlus docs leave a rule open](#where-the-tplus-docs-leave-a-rule-open):
  the choices this engine had to make.
- [What this does NOT prove](#what-this-does-not-prove): the limits.
- [docs/benchmarks.md](docs/benchmarks.md): the Ed25519 check is most of
  the cost of an order, so replay checks signatures on several threads
  ahead of the single-threaded matching.

## What this is

A small, single-market limit-order-book matching engine in Rust. It is
designed to be **deterministic** and **checkable by replay**: someone
holding the event log can replay it and confirm that the operator's
published results follow from that log, within the limits listed under
"What this does NOT prove". Every order and cancel in the log is signed
by its account's key. A hash chain covers the input and output logs,
root signers sign a Merkle root over the whole engine state at each
checkpoint, and a proof shows that one account's balances, one order or
one pending fill is, or is not, under a signed root.
A separate verifier, `vme-verify`, replays a log from scratch, runs an
independent auditor on every event, and checks every signed commit
against the replay. Three root signers named in the header each replay
the log and sign the commits; a commit counts only when 2 of the 3
signed it. An optional,
clearly labeled **simulation** of a measurement allow-list counts a
signer only if a simulated vendor quote says it runs an allowed build.
It is **not** attestation and gives no TEE or hardware guarantee.

This is a learning and portfolio project. It is **not production software**,
it is **not affiliated with any exchange**, and it makes **no real security
or TEE guarantees**. The matching rules follow the author's reading of
tPlus's public docs (docs.tplus.cx). Where the docs leave a detail open,
the engine makes its own choice: see "Where the tPlus docs leave a rule
open".

What the project does:

- Price-time priority, FIFO within a price level, every trade at the
  maker's price. Integer ticks and lots only.
- Limit, IOC, reduce-only IOC and post-only orders. A post-only order
  that would cross another account's live (unexpired) resting order is
  rejected; otherwise it cancels any of its own account's resting orders
  it crosses and rests at once, much as the tPlus docs describe (they
  judge "own" per signer, this engine per account; an account at its
  open-order cap is refused even when those cancels would make room).
- Configurable self-trade prevention, recommended setting
  cancel-the-resting-order. Two kinds of order ignore the setting: a
  reduce-only order never trades with its own account (it cancels its
  own resting order and keeps matching), and a post-only order cancels
  its own crossing orders and rests.
- An optional speed bump of 0–100 ms that every new order except
  post-only waits out (cancels do not), timed from input timestamps in
  nanoseconds. Unlike the tPlus docs, liquidations wait too: here the
  liquidator is an operator-held key, and it gets no faster lane than
  users.
- Fills are Confirmed when matched, then Finalized or Rolled back one
  at a time, by operator inputs that name the fill. Each account has
  live balances (every fill not rolled back) and settled ones
  (finalized fills only). A rollback reverses the fill's live balances
  exactly. With the maker at fault, the maker's order is cancelled and
  the taker's lots are matched again (a limit order) or cancelled (an
  IOC); a taker is cancelled after `max_reverts` such reverts in a row
  (a header field, 1 to 255, default 3), and a taker already cancelled
  stays cancelled. With the taker at fault, every fill of that match is
  reversed and the book is left as it is. A fill pending more than 5
  minutes is reverted by the engine itself.
- Caps on open orders (overall and per account), pending fills,
  registered accounts and recent signed inputs, each with a hard limit in code, so a
  hostile log or header cannot make memory grow without bound. A waiting
  reduce-only order (a liquidation) sits outside the open-order caps, so
  a full book never refuses it; each account may have one of its own
  waiting and one from the liquidator key. A waiting IOC is outside the
  per-account cap (an account at its cap can still take, as in the
  tPlus docs) but inside the overall one, and each account may have at
  most as many IOCs waiting as its per-account cap. One account can
  therefore hold up to twice its per-account cap, and cannot fill the
  overall cap if that is more than twice the per-account one; several
  accounts together still can.
- Signed orders and cancels (Ed25519, `ed25519-dalek`, `verify_strict`).
  The log header lists every account with its public key, plus a
  liquidator key that may sign reduce-only orders for any account.
  Replay protection: an order's signed creation time must be within 5
  minutes before or 5 seconds after its arrival, and its client order id
  may not repeat within that window, even after a rollback. A cancel
  names its order by the client order id the account signed. Each order
  carries an expiry of at most 30 days; an expired order never fills.
- A binary input log in, a binary output log out, and replay from the input
  log alone.
- A hash chain (SHA-256) whose first link covers the input log's header
  and each further link one input record plus the output records it
  caused. At every `Checkpoint` input, a Merkle root over every account
  (live and settled balances), resting order, waiting order, pending
  fill, revert count, replay-protection entry and counter. The tree is
  a sparse Merkle tree over hashed keys, kept up to date: a commit
  rehashes only the paths of the leaves changed since the last one. A commit
  (input sequence number, checkpoint number, leaf count, root, chain
  head) is made after every checkpoint. Each of three
  root signers named in the header replays the log itself and signs
  the commits its own replay makes into its own commit log, so the
  output log stays reproducible by anyone. A commit is certified when
  2 of the 3 signers signed it; one key never counts twice. `vme
  prove` writes a proof that an account, order, waiting order or
  pending fill is, or is not, in a commit, and `vme check-proof` checks
  it against a certified
  commit, replays the log, and reports what became of the fills pending
  at that commit: finalized or rolled back since (counted only once a
  certified commit covers the decision), or still pending.
- A verifier (`vme-verify`, its own crate) that replays the input log
  from scratch and fails on any of: a bad header, a malformed record or
  trailing bytes; no signer keys pinned (unless `--no-pin`), or keys
  that differ from the header's; a log with no commit at all; an
  output the independent auditor rejects, or an engine state that
  differs from the auditor's at a commit; a commit tree that is not
  well formed; a commit replay makes that fewer than 2
  of the 3 signers signed; a signed commit that is extra, different
  from the replay's, or past the end of the input log; one signer
  signing two different commits for one input (equivocation); or a
  published output log that differs from the replay's. A file that
  does not decode, or a signature by no signer key, is only a note.
  It also prints where the fills stand: how many are finalized, rolled
  back (by reason) and still pending.
- A **SIMULATED** measurement allow-list (`--sim-*` flags): a
  measurement is a tagged hash of a build (`vme sim-measure FILE`), a
  simulated vendor key signs a quote binding a signer key to a
  measurement for one deployment, and only signers whose quote names an
  allowed measurement count toward 2 of 3. In the sample the vendor key is a
  public test key, so anyone can make any quote: this shows the
  bookkeeping only, and is not attestation.
- Randomized input testing: the same auditor rebuilds the market
  from the output events and checks the invariants after every event.

## Layout

```
Cargo.lock                Exact dependency versions (replay must run the same code)
Cargo.toml                Workspace: shared lints (forbid unsafe, no floats,
                          no panics), one target/, [profile.dev] debug = 1
rust-toolchain.toml       Pins Rust 1.100.1 stable
clippy.toml               Bans wall-clock reads and HashMap/HashSet (determinism)
crates/README.md          What each crate is for
crates/engine/            vme-engine library and the vme CLI (dependencies:
                          ed25519-dalek, sha2, zeroize; the test-keys
                          feature is for tests and the example)
  src/lib.rs              Crate root: modules and public exports
  src/types.rs            Price, Qty, Ts, ids, Side, OrderKind, Config
  src/event.rs            Input and output events, reject/cancel reasons
  src/book.rs             Order book (BTreeMap by price, then priority)
  src/engine.rs           Matching, speed bump, self-trade, fill finalize
                          and rollback, stale fills, checkpoints
  src/state.rs            Book, waiting orders, live and settled balances,
                          pending fills, revert counts, and the
                          per-account counts for the caps
  src/auth.rs             Key registry, signed bytes, signature, window and
                          expiry checks
  src/seen.rs             Replay seen-set: ids already used, per-stream
                          quota, watermarks
  src/test_keys.rs        TEST ONLY signing keys from fixed public seeds
                          (only with the test-keys feature or in unit tests)
  src/codec.rs            Canonical binary encoding of the input, output,
                          commit log, proof and quote files; 64-hex-digit parsing
  src/merkle.rs           SHA-256 sparse Merkle tree, kept up to date as
                          leaves change (two-child nodes only);
                          proofs of presence and absence;
                          a from-scratch build on several threads
  src/leaf.rs             Merkle leaves: the engine state as tree entries
  src/commit.rs           Hash chain, signed commits, 2-of-3 certification,
                          proofs, standing and certified standing
  src/sim.rs              SIMULATION: measurements and vendor quotes
  src/replay.rs           Replay an input log from scratch, with the chain
                          and a commit per checkpoint; signatures checked
                          in parallel blocks
  src/par.rs              Map a slice on scoped threads, results in order
  src/test_util.rs        Test-only helpers (unit tests live in each src file)
  src/bin/vme.rs          CLI: vme replay, prove, check-proof, sim-measure
  examples/sample_log.rs  Writes a small sample input log, a commit log per
                          root signer, and SIMULATED quotes, a stand-in
                          build file and an allow-list
  tests/repo_hygiene.rs   Checks README sections, required docs, unsafe ban
crates/verifier/          vme-verifier library and the vme-verify CLI
                          (dependencies: vme-engine, ed25519-dalek;
                          proptest is test-only)
  src/lib.rs              Crate root: modules
  src/audit.rs            Independent auditor: checks every invariant and
                          rule after every event, reports a violation
  src/verify.rs           The verifier's checks, file size caps
  src/sim.rs              SIMULATION: which signers the allow-list admits
  src/bin/vme-verify.rs   CLI: vme-verify
  tests/randomized.rs     Property tests on random and mutated logs
  tests/proptest-regressions/  Saved failing cases, re-run first
crates/fuzz/              vme-fuzz: the checks behind each fuzz target, on
                          stable (signs with test-only keys, own feature)
  src/lib.rs              Crate root: re-exports the checks
  src/checks.rs           decode, replay_bytes, ops, and their unit tests
fuzz/                     cargo-fuzz package (nightly, its own workspace)
  Cargo.toml, Cargo.lock  Its manifest and lock (shared crates pinned as in ./Cargo.lock)
  fuzz_targets/           One-line targets: decode, replay_bytes, ops
scripts/check.sh          Local check: fmt, clippy, ship features, tests, target/ size
scripts/soak.sh           Long randomized run (release build, ~2x target/)
scripts/mutation_check.sh Plants known bugs and checks the tests catch each one
scripts/fuzz.sh           Coverage-guided fuzzing (opt-in; nightly + cargo-fuzz)
scripts/bench.sh          Release-build benchmark run; writes results/ and
                          docs/benchmarks.md
scripts/no_test_keys_in_ship.sh  Fails if a normal build turns on test-keys
crates/bench/             vme-bench, never shipped (dependencies, all behind
                          its own test-keys feature: vme-engine with
                          test-keys, vme-verifier, ed25519-dalek)
  src/stats.rs            Integer nearest-rank percentiles
  src/workload.rs         Seeded synthetic logs (a guess at order flow)
  src/measure.rs          The timed runs; the only clock reads in the repo
  src/results.rs          CSV results files and the generated report
  src/bin/vme-bench.rs    CLI: vme-bench run, report
docs/benchmarks.md        GENERATED from results/ by vme-bench report
results/                  Machine-written benchmark CSVs (with run metadata)
```

## Build

Requires rustup. `rust-toolchain.toml` pins stable Rust 1.100.1, which
rustup installs on first use. The first build downloads `ed25519-dalek`,
`sha2`, `zeroize` and the crates they use (and, for tests, `proptest`)
from crates.io; nothing uses the network at runtime.

```
cargo build --workspace
du -sh target          # keep under 1.5 GB; cargo clean if over
```

Build the shipped binaries with default features, as above or with
`-p vme-engine -p vme-verifier`. `--all-features` would pull the
test-only keys into `vme` and `vme-verify` through the bench and fuzz
crates.

## Run a replay

```
mkdir -p out
cargo run -q --example sample_log --features test-keys -- out/sample.vmei out/sample
cargo run -q --bin vme -- replay out/sample.vmei out/sample.vmeo --text out/sample.txt
cargo run -q --bin vme -- replay out/sample.vmei out/again.vmeo --expect out/sample.vmeo
cargo run -q --bin vme -- prove out/sample.vmei 8 account 4 out/account4.vmep
PIN=43675d1452228913f7dfbe5c7554dd17240a574bf96a00bb631c009834d6ab11,43978b7578faf6637796d9d16a5837bb747363e9d600afc3c9a61a0073741577,da3070680690bd7d785c7ca4bbdf239449cf1f2a4cb6237f89cff53f06aca341
VENDOR=2d4a89c2676cd0731178f6695d7b9a8dda2be272941ce9ccd0c37ab2fa544aeb
cargo run -q --bin vme -- check-proof out/sample.vmei out/account4.vmep \
  out/sample-signer0.vmec out/sample-signer1.vmec --signers $PIN
cargo run -q --bin vme -- prove out/sample.vmei 10 fill 2 out/fill2.vmep
cargo run -q --bin vme -- check-proof out/sample.vmei out/fill2.vmep \
  out/sample-signer0.vmec out/sample-signer2.vmec --signers $PIN \
  --sim-quotes out/sample.vmeq --sim-allow-list out/sample-allow.txt --sim-vendor-key $VENDOR
cargo run -q --bin vme -- prove out/sample.vmei latest seen 2 orders 5 out/seen.vmep
cargo run -q --bin vme -- check-proof out/sample.vmei out/seen.vmep \
  out/sample-signer0.vmec out/sample-signer1.vmec --signers $PIN
cargo run -q --bin vme-verify -- out/sample.vmei out/sample-signer0.vmec out/sample-signer1.vmec \
  --output out/sample.vmeo --report out/verify.txt --signers $PIN \
  --sim-quotes out/sample.vmeq --sim-allow-list out/sample-allow.txt --sim-vendor-key $VENDOR
cargo run -q --bin vme -- sim-measure out/sample-build.txt
```

`vme replay` prints a short summary, including the input sequence
numbers that have a commit and the final chain head. `--text` writes a
readable listing of every output event to a file, and `--expect` checks
that the output equals an earlier output log byte for byte. The example
writes one commit log per root signer, each signed with that signer's
**test-only** key, plus a **SIMULATED** quote file, a stand-in build
file and an allow-list naming that file's measurement (the last
command above prints the same value). A
root signer with a real key would run `vme replay IN OUT --commits FILE
--sign SEEDFILE`, where SEEDFILE holds the 32-byte Ed25519 seed of one
of the header's three signer keys: it replays the log itself and signs
only the commits its own replay makes, and refuses to sign if
`--expect` differs or the log ends in a malformed record.

`vme prove IN (SEQ|latest) KEY PROOF` writes a proof that one leaf is
in the state at the commit made after input SEQ (or the last one). KEY
is `account ID`, `order ID` (resting), `waiting ID`, `fill ID`
(pending), `engine` (the engine leaf: next input, next checkpoint, last
time), or `seen ACCOUNT (orders|liquidator|cancels) CLIENT-ORDER-ID`
(a seen-set entry: an input of that stream with that client order id
that the replay window still remembers). The streams are the account's
own orders, liquidator orders against the account (ACCOUNT is the
liquidated account) and cancels, which have their own client order
ids. An entry means an input passed its signature and window checks
and was recorded, not that it was accepted. The example above proves
that account 2 has no remembered order with client order id 5; for a
present entry, `vme check-proof` also prints a time up to which a new
input with that id is refused, at least (the entry may stay longer),
and until when it counts toward the stream's quota. For an absent one
it notes what could still refuse a new input with that id, such as a
live order of the account with the same id. If there is no such leaf, it writes a proof of that
instead, and `vme check-proof` then prints "OK: no such leaf is in the
certified commit" with a line on what the absence means at that commit
(see "What this does NOT prove"). An account leaf holds two pairs of balances: live ones,
which include fills a rollback can still undo, and settled ones, from
finalized fills only, which nothing later can undo. `vme check-proof IN PROOF COMMITS... (--signers
HEX,HEX,HEX | --no-pin) [--sim-quotes Q --sim-allow-list L
--sim-vendor-key HEX]` takes the same key and simulation flags as
`vme-verify`. It prints the signer keys from IN's header, replays IN,
and requires the commit replay makes at the proof's input to be
certified: signed by 2 of the 3 signers in the commit logs given (only
admitted signers count with `--sim-*`), with no signer having signed a
different commit for that input. A commit log that does not decode is
skipped with a note. It rebuilds the commit's root from every leaf of
its replayed state and requires it to equal the signed one. It then
checks the proof and reports what became
of the fills pending at that commit (and of the proved fill, for a
pending-fill proof): finalized or rolled back since and
covered by a certified commit, decided after the last commit, or still
pending. An uncertified commit, a root that the rebuild does not give,
a proof that does not check, a
decision that later commits follow but none of them certified, or
pinned keys that differ is a failure (exit 1); a missing pin is bad
usage (exit 2). **Get the signer keys out of band** and pass them
with `--signers`: the header is written by the operator, so its keys
prove only that whoever wrote the log also named the signers. With
`--no-pin` the OK line says the keys were NOT pinned. The
formats are specified at the top of `crates/engine/src/codec.rs` and
`crates/engine/src/leaf.rs`.

`vme-verify IN COMMITS... (--signers HEX,HEX,HEX | --no-pin) [--output
OUT] [--report FILE] [--sim-quotes Q --sim-allow-list L --sim-vendor-key
HEX]` replays IN from scratch and runs the checks in the verifier bullet
above. The keys above are the sample's **test-only** keys; in real use,
get them out of band. Without `--signers` the verification fails unless
`--no-pin` says to accept the header's keys unchecked, and the OK line
says which it was. Give each signer's commit log; every commit replay
makes must be signed by 2 of the 3 signers across them, and a log may
stop early. Every validly signed commit must agree with the replay, and
one signer's two different signed commits for the same input are
reported as equivocation with both commits. A file that does not
decode, or holds signatures by no signer key, is only a note. With the
`--sim-*` flags, a signer counts only if the simulated vendor's quote
for it, made for this deployment, names a measurement on the
allow-list (one 64-hex measurement per line, either case, `#`
comments), and its key is not the vendor key. The vendor key must be a
valid Ed25519 public key, obtained out of band, and held by none of
the signers. `vme sim-measure FILE` prints a file's
simulated measurement. This is a **simulation**: no hardware checked
anything. It reads at most 1 GiB of input log and 256 MiB of each other
file, all in memory, and audits every event, so time and memory grow
with the log (the state comparison runs only at commits). It prints a
few lines (at most 10 notes and 10 failures), including the fill standing, and exits 0 if every check
passed, 1 if one failed (a bad header included), 2 on bad usage or
unreadable files; `--report` writes every commit with its signers,
the auditor's counts and every failure to a
file. Inputs after the last commit are reported, not failed: a running
market always has some. A pass says the logs are consistent, not that a
fill is final: read the standing line.

## Test

```
scripts/check.sh       # fmt + clippy -D warnings + ship features + tests + target/ size
```

Full output goes to `out/check-*.log`. The script prints only a summary.
There is no CI. This script is the gate. It includes 256 random cases per
property.

## Fuzz

Two kinds: **randomized input testing** with `proptest` on stable Rust,
which `scripts/check.sh` runs, and opt-in **coverage-guided fuzzing**
with `cargo-fuzz`, which needs nightly and stays outside the stable
build.

```
scripts/soak.sh 50000  # 50 000 cases per property, release build
scripts/fuzz.sh all 600  # 10 minutes per fuzz target (nightly)
```

Fuzzing needs a one-time setup with network access:
`rustup toolchain install nightly`, `cargo install cargo-fuzz`, and
`(cd fuzz && cargo +nightly fetch)`. After that `scripts/fuzz.sh` runs
offline. It has three targets, whose checks live in `crates/fuzz` and
are unit-tested on stable:

- `decode`: every file decoder never panics, and what decodes
  re-encodes to the same bytes.
- `replay_bytes`: arbitrary bytes run through the verifier library with
  no commit logs, which never panics, and the independent auditor never
  disagrees with the engine. Seeded with the sample log.
- `ops`: bytes read as a config and a stream of signed orders, cancels,
  checkpoints, finalizes and rollbacks, with edge cases (time going back, window and expiry
  limits, out-of-range prices and quantities, unknown accounts). Random
  bytes cannot forge Ed25519 signatures, so this target signs with the
  test-only keys to reach the matching code. The auditor checks every
  event, and the stream must replay and verify the same as a log.

Crash inputs go to `fuzz/artifacts/<target>/`, and full output to
`out/fuzz-<target>.log`. `FUZZ_TOOLCHAIN` names a dated nightly to
reproduce a run.

The soak also replays the sample log in two separate processes and
compares the outputs, and runs `vme-verify` on it: exit 0 on the honest
logs, exit 1 with one signature bit flipped.

The properties: random valid logs keep every invariant; replay is
deterministic; arbitrary bytes never panic; valid logs with random bytes
overwritten never panic and stay consistent; extreme prices and quantities
never overflow silently; there is one commit per checkpoint, each
commit's chain head matches a recomputation from the two logs, its root
covers exactly the engine's state, sampled proofs check, each fill's
reported standing matches an independent oracle, and live and settled
balances match a recomputation from the trades and decisions; mutated
commit logs, proofs and leaves are refused or decode canonically. The
invariants (book never crossed, no order fills twice, quantity
conserved, price-time priority, maker price, reduce-only, each fill
decided once and reversed exactly, and more) are checked after every event by an
independent auditor in `crates/verifier/src/audit.rs`. The verifier
accepts every honest random log with the signed commit logs of any two
or three root signers and refuses it with fewer, and a signer's commit
log with random bytes overwritten passes only if it still decodes to
its honest commits; an input log with random bytes
overwritten passes only if it yields the same commits and output. A
fixed-seed test checks
that the generator reaches every important path. Failing cases are saved in
`crates/verifier/tests/proptest-regressions/` and re-run first.

`scripts/mutation_check.sh` plants 159 known bugs in the engine, the
`vme` CLI and the verifier, one at a time, and checks that the tests catch every one (the
randomized tests, or the unit tests for header, leaf, tree, signature
and verifier checks that generated logs cannot reach).
Each run has a time limit (`MUTATION_TIMEOUT`, default 300 s),
and a planted bug that does not compile is reported as `BROKEN`; a
failure with no failed test (a full disk, say) is `ERROR`, not caught. Sources
are restored afterwards, even on failure.

## Benchmark

```
scripts/bench.sh           # full run (about 5 minutes on an idle
                           # laptop, plus the build): replaces
                           # results/*.csv and docs/benchmarks.md
                           # only if the whole run succeeds
scripts/bench.sh --quick   # small smoke run into out/bench-quick/;
                           # leaves results/ and docs alone
```

It times, on a seeded synthetic log: each
`Engine::apply` by input kind, the same split into `Engine::check`
(signature and other stateless checks) and `Engine::apply_checked`
(matching and the rest), the signature check alone, a
checkpoint and its commit root against 100 to 60 000 resting orders,
and replay and `vme-verify` throughput. The tables are in
[docs/benchmarks.md](docs/benchmarks.md), generated from `results/`;
its opening notes say how to read them. They come from one laptop, one
workload and one build, and are not a latency claim. The bench signs
its logs with the test-only keys through its own `test-keys` feature,
which a normal workspace build never turns on (`scripts/check.sh`
checks this).

## Where the tPlus docs leave a rule open

The matching rules follow the public tPlus docs at docs.tplus.cx, as read
in December 2026. Where the docs do not say how a rule works, this engine
had to choose. "Not stated" means the docs are silent; it says nothing
about how tPlus actually behaves.

| Rule | The docs say | This engine |
|---|---|---|
| When a taker is cancelled after reverts | After "repeated reverts with no finalized fill in between"; no number | After `max_reverts` such reverts (a header setting, 1 to 255, default 3) |
| Priority of a taker's re-matched quantity | Re-matched against remaining liquidity; priority and speed bump not stated | It gets a new priority and does not wait out the speed bump again |
| What a taker at fault leaves in the book | The whole match is reverted; whether makers' orders come back is not stated | Only balances are reversed; the book stays as later inputs left it |
| Who is at fault for a stale fill | Reverted if it reaches clearing more than 5 minutes after matching; the at-fault party is not named, and two pages differ | The engine reverts it, with the taker at fault |
| Which position reduce-only checks | "Your current position"; whether confirmed but unfinalized fills count is not stated | They count |
| What happens to a waiting order at release | Requests leave in arrival order; a re-check against the book and when time priority starts are not stated | Re-checked against the book at release; priority starts when it enters the book |
| What a checkpoint commits to | Balances, inventories and nonces, signed; no Merkle root or proofs stated | A Merkle root over the whole state, with proofs of presence and absence |

A few differences are deliberate rather than gaps in the docs:

- Liquidation orders wait out the speed bump here, because the
  liquidator is an operator-held key and gets no faster lane than users.
- The speed bump is a fixed wait. In the docs an order also keeps waiting
  while exempt requests and cancels are still arriving.
- Self-trade prevention is judged per account, not per signer, and an IOC
  that meets only its own orders ends cancelled rather than rejected.
- Each fill is finalized on its own; the docs finalize a match's valid
  fills together.
- Rate limits: the docs limit requests per second at the gateway. This
  engine instead caps recent signed inputs per account inside the replayed
  rules, so the cap itself is checkable.
- Not built: market orders, GTD, fill-or-kill, replace and amend, trigger
  orders and sync quotes.

## What this does NOT prove

Replaying the same input log gives byte-identical output,
so anyone with the log can recompute the results. Each order and cancel
is signed by its account's key, so the operator cannot invent, alter or
(within the window) replay a user's orders. At each checkpoint input
a commit is made: a Merkle root over
the engine's whole state and the head of a hash chain over the header
and every input and output record so far. Each of three root signers
replays the log and signs the commits its own replay makes, and a
commit counts once 2 of the 3 signed it. A signed commit binds its
signers to those exact logs up to that point. Two signers agreeing is
still only a claim until someone replays: `vme-verify` replays the
whole input log, audits every event, and checks every signed commit
against the replay. What it confirms is limited to the logs it is
given and to the list below.
The sample log and the tests sign with **test-only keys from public
seeds**, which protect nothing.
Randomized testing finds bugs; it does not prove there are none. The
auditor is a second implementation written by the same author, so a
misunderstanding shared by both would go unnoticed.

This project does **not** show:

- **That anyone ran the code they claim to run.** The
  "measurement" is a **simulation**, not hardware attestation, and gives
  no TEE guarantee. A measurement is just a hash someone computed; a
  quote is just a signature by a "vendor" key, which in the sample is a
  public test key. Nothing ties a signer's key to the code it runs. A
  simulated quote names one deployment but has no nonce or expiry, so
  it never goes stale: it says nothing about what a signer runs today.
  The vendor key must come out of band, and a signer holding it could
  quote itself (the tools refuse to count a signer whose key is the
  vendor key, but cannot see who else holds it).
- **That the signers are independent.** 2 of 3 helps only if no single
  party holds two signer keys. The header names the keys but not who
  holds them; one operator holding all three makes the threshold
  meaningless. A signer that signs without replaying, or that runs the
  same buggy engine, adds nothing a second replay would not.
- **That the log is complete or uncensored.** A verifier can check only the
  events it was given. Orders dropped before entering the log are invisible.
- **That ordering was fair before sequencing.** The operator chooses the
  input order. The engine proves only what follows from that order.
- **That timestamps are honest.** The operator sets input timestamps, and
  those drive order expiry and the speed bump. They are only as honest as
  the operator.
- **That a signed root still stands.** A commit says what the state was
  at that input. A later rollback of any fill still pending in that
  state undoes it; a live balance includes those pending fills.
  `vme check-proof` replays to the end of the log it is given and
  reports what became of them (finalized or rolled back counted only
  when a certified commit covers the decision), but a log that ends
  sooner than the operator's real one can hide a later rollback. Rely
  on the settled balances in an account leaf, which hold finalized
  fills only.
- **Queue position.** A resting-order proof shows the order's priority
  number, not how many orders are ahead of it at its price; for that,
  replay. Lots put back by a rollback get a new priority number (a
  guess), so priority numbers from before and after a rollback
  do not compare.
- **A single settled fill.** Only pending fills are leaves of the tree.
  Once a fill is finalized or rolled back it leaves the tree, and an
  account leaf shows only net balances, so proving a past fill ('I
  bought Q at P from you') needs both full logs to recompute the chain.
- **More than one key's absence, or what it means.** A proof can show
  that one key has no leaf in a commit: an order is not resting, an
  order is not waiting, a fill is not pending, an account has no leaf.
  Each says only that, at that commit:
  - An order that is not resting may be waiting, filled or cancelled;
    showing it is not live takes both an `order` and a `waiting` proof.
    And it may rest again: while it has pending fills as taker, a
    rollback with the maker at fault puts lots back on the book under
    the same id.
  - A fill that is not pending was either decided (finalized or rolled
    back) or not made yet.
  - An account gets a leaf with its first accepted order, so "no
    account" means none of its orders was accepted yet, or it is not
    registered.

  `vme check-proof` prints a line saying which case it is, from its own
  replay. Leaves are placed by the hash of their key, so there are no
  range proofs: showing that an account has no other orders needs a
  replay.
- **That the whole history was committed.** A commit is made only at a
  checkpoint, which the operator chooses when to send. Inputs after the
  last one, and a malformed record at the end of a log, are under no
  signed commit. `vme check-proof` checks one commit; `vme-verify` checks
  that every checkpoint in the input log it is given has a commit
  signed by 2 of the 3 signers, and that input log may itself be cut
  short.
- **That the signers' keys are safe.** `vme replay --sign` reads the
  seed from a plain file and tries to wipe its copies in memory when
  done (`zeroize`, best effort: the operating system or allocator may
  keep other copies), with no hardware key or key management.
- **That a rollback was justified.** `Checkpoint`, `Finalize`,
  `Rollback` and `Tick` are operator-only inputs. The operator can roll
  back any fill not yet finalized, and name either party at fault,
  undoing trades it dislikes; it can also let a fill go stale by not
  finalizing it for 5 minutes, and one forward jump of its timestamps
  reverts every fill pending more than 5 minutes before the new time.
  The log cannot show whether a real settlement failure caused it.
  Naming the maker at fault cancels the maker's whole order; it also
  lets the operator choose when the taker's restored lots are matched
  again, against the book as it is then, without the speed bump.
  Naming the taker at fault takes the lots the makers sold or bought
  out of the book for good: their orders are not restored. A fill whose
  stale revert would overflow a balance holds back the stale reverts of
  every younger fill, and while it does, the operator can finalize it
  or any of them although they are stale (a rule of this engine's own; only
  balances near the integer limits reach it). The users' signed orders behind a rolled-back
  fill cannot be resubmitted within the 5-minute window, because their
  client order ids stay used. Re-signing one with
  a newer creation time is refused too, and keeps that id blocked until
  5 minutes after the newest such attempt: resubmit with a new client
  order id instead.
- **That there is one history.** Signers could sign two different logs
  or roots and show each to a different party (equivocation). With 2 of
  3, two certified histories need at least one signer to sign both; one
  signer's two signed commits for the same input with different
  contents prove it, and `vme-verify` reports such a pair when it is
  given both commit logs, but nothing collects them, and there is no
  transparency log to stop it.
- **Performance.** `docs/benchmarks.md` reports one run on one laptop
  with a synthetic workload that is a guess. It does not show
  how the engine behaves under real order flow, on other hardware, or
  with disk and network I/O, and it is not a latency guarantee.
- **Who the keys belong to.** The operator writes the account keys, the
  liquidator key and the three root signer keys into the header. A
  verifier must get the real keys out of band and compare.
  That registry keys are unique and in order is checked when a log is
  read, so only by someone who replays. There is no key rotation or revocation, and
  an account cannot be added without starting a new log.
- **That liquidations were warranted.** The liquidator key can send a
  reduce-only order for any account at any price; nothing checks margin.
  Its order cancels any of the account's own resting orders it reaches,
  sits outside the open-order caps, and cannot be cancelled by the
  account. An operator that also holds the liquidator key can place
  resting orders at bad prices and then liquidate an account into them.
- **That the engine is correct.** The verifier reuses the engine crate
  to replay, so it confirms the operator's results are what
  *this* engine gives on *this* log. The auditor catches an engine bug
  only where its own model of the rules disagrees; a bug in a rule both
  share, or in the leaf encoding and tree (which the verifier recomputes
  with engine code), would appear in both.
- **That the matching rules match tPlus or any real venue.** They are a
  model of the author's reading of tPlus's public docs. Where the docs
  leave a rule open, the choice here is a guess; "Where the tPlus docs
  leave a rule open" lists them and the deliberate differences.
- **That resting orders cannot react during the bump.** Resting makers
  see a new order only after it is in the log, but they can cancel
  while it waits out the bump, before it matches. This is a property of
  any taker-delay design; the bump follows the tPlus docs, and this
  project does not judge that choice.
- **That signed orders execute promptly.** An order is accepted up to 5
  minutes after its signed creation time, so the operator can hold a
  signed order that long and run it at a stale price. One forward jump of
  the operator's timestamps makes every order in flight fail the window.
  Use short expiries. An expired resting order stays in the book, and
  counts toward the caps, until matching reaches it (a post-only order
  ignores it).
- **That cancels were applied promptly.** Cancels are not delayed by the
  speed bump, but the operator chooses where a signed cancel goes in the
  log: it can hold it for up to the 5-minute window, or put it after a
  taker that fills the order first.
- **Which refusals are final.** Most refusals of a signed input are
  final: the operator can never accept that same input later. That
  includes every refusal after the replay check records the input (caps,
  post-only, duplicate client order id, unknown order), `Replayed`,
  `TooManyRecentOrders`, and bad price, quantity, account, expiry rules
  or signature. Not final: `TimestampDecreased`, and `Expired` or
  `OutsideWindow`, which are judged at the input's own timestamp. A
  refused input does not move the engine's clock, so an order refused at
  a far-future timestamp, or with a creation time still in the future,
  can be accepted later at a normal timestamp. Such a refusal is final
  only once the engine's clock has passed the expiry or the window
  bound.
- **That the quota is generous.** Each account may have at most
  `max_recent_orders_per_key` orders, and as many cancels, in any
  5-minute window (counted from the later of creation and arrival). An
  order refused for that is refused for good, and so is any later order
  of the account created no later than it, so clients must give later
  orders later creation times. A refused duplicate keeps its id blocked
  longer (see above) without using a quota slot, but each stream keeps
  at most twice its quota of ids in all, so a client that keeps
  re-sending old ids can get its own new orders refused.
- **That the operator did not censor through the caps.** The operator
  chooses the caps in the log header. Small caps let it refuse orders
  (`TooManyOpenOrders`, `TooManyAccountOrders`, `TooManyRecentOrders`)
  or cancel resting remainders (`BookFull`, `AccountFull`) while every
  result still replays correctly; a per-account cap of 1 allows one
  order per account, plus one waiting IOC and the reduce-only slots.
  A small `max_pending_fills` cancels takers once that many fills are
  pending (`PendingFillsFull`), and the operator keeps the cap full
  just by not deciding fills, for up to 5 minutes each. A small
  `max_reverts` lets a few maker-at-fault rollbacks cancel a taker
  (`TooManyReverts`). A
  group of accounts can fill the overall cap and have everyone else's
  new orders refused. The caps bound
  memory; they are not a claim of resistance to denial of service.
- **Economic safety.** No margin, funding or liquidation logic, and no risk
  checks beyond the caps and reduce-only rules described above.
- **Resistance to a skilled attacker.** It has not been audited. It uses
  widely used crates (ed25519-dalek, sha2), but the way this project
  uses them has not been reviewed.
