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

# Write a small signed input log and each signer's signed commit log
cargo run -q --example sample_log --features test-keys -- out/sample.vmei out/sample

# Replay it into an output log and a readable list of events
cargo run -q --bin vme -- replay out/sample.vmei out/sample.vmeo --text out/sample.txt

# Replay from scratch and check the outputs and the signed roots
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

A single-market matching engine that is **deterministic** and
**checkable by replay**, within the limits under "What this does NOT
prove".

It is a learning and portfolio project: **not production software**,
**not affiliated with any exchange**, with **no real security or TEE
guarantees**. The rules follow the author's reading of the public tPlus
docs; where they leave a detail open, see "Where the tPlus docs leave a
rule open".

### Matching

- Price-time priority, FIFO within a price level, every trade at the
  maker's price. Integer ticks and lots only.
- Order types: limit, IOC, reduce-only IOC (as used for liquidations)
  and post-only.
- A post-only order that would trade on arrival is rejected. If it
  crosses only its own account's orders, it cancels them and rests.
- Configurable self-trade prevention (recommended: cancel the resting
  order). A reduce-only order never trades with its own account.
- An optional speed bump of 0 to 100 ms, timed from input timestamps.
  Every new order waits it out except post-only; cancels never wait.

### Fills and rollback

- A fill is Confirmed when matched, then Finalized or Rolled back by an
  operator input that names it.
- Each account has live balances (every fill not rolled back) and
  settled ones (finalized fills only). A rollback reverses the fill's
  balances exactly.
- **Maker at fault:** the maker's order is cancelled, and the taker's
  lots are matched again (limit) or cancelled (IOC). After `max_reverts`
  such reverts in a row (default 3), the taker is cancelled.
- **Taker at fault:** every fill of that match is reversed.
- A fill still pending after 5 minutes is reverted by the engine itself.

### Signed inputs and limits

- Every order and cancel is signed with Ed25519 (`ed25519-dalek`,
  `verify_strict`). The log header lists each account's key, plus a
  liquidator key that may sign reduce-only orders for any account.
- Replay protection: an order's signed creation time must be within 5
  minutes before or 5 seconds after its arrival, and its client order
  id may not repeat within that window, even after a rollback.
- Each order expires after at most 30 days.
- Caps on open orders (overall and per account), pending fills,
  accounts and recent signed inputs, each with a hard limit in code, so
  a hostile log cannot make memory grow without bound.

### Logs, commits and proofs

- A binary input log in, a binary output log out; replay needs only the
  input log.
- A SHA-256 hash chain covers the header and every input and output
  record.
- At every `Checkpoint` input, the engine makes a commit: a root over
  the whole state (balances, orders, pending fills, replay-protection
  entries) in a sparse Merkle tree, plus the chain head.
- Three root signers named in the header each replay the log and sign
  the commits their own replay makes. A commit counts once 2 of the 3
  have signed it.
- `vme prove` writes a proof that an account, order or fill is, or is
  not, under a commit; `vme check-proof` checks it and reports what
  became of the fills pending at that commit.

### The verifier

`vme-verify` replays the input log from scratch and runs an independent
auditor on every event. It fails if:

- a file is malformed, or no signer keys are pinned (unless `--no-pin`);
- the auditor rejects an output, or the state differs from the
  auditor's at a commit;
- a commit is signed by fewer than 2 of 3 signers, or a signed commit
  differs from the replay's;
- one signer signed two different commits for one input (equivocation);
- the published output log differs from the replay's.

It also reports how many fills are finalized, rolled back and still
pending.

### A SIMULATED allow-list

With the `--sim-*` flags, a signer counts only if a simulated vendor
quote says it runs an allowed build. In the sample the vendor key is a
public test key, so anyone can make any quote: this shows the
bookkeeping only. It is **not** attestation.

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
# Write the sample input log, signed commit logs and SIMULATED quotes
cargo run -q --example sample_log --features test-keys -- out/sample.vmei out/sample

# Replay it into an output log and a readable list of events
cargo run -q --bin vme -- replay out/sample.vmei out/sample.vmeo --text out/sample.txt

# Replay again and check the output is identical, byte for byte
cargo run -q --bin vme -- replay out/sample.vmei out/again.vmeo --expect out/sample.vmeo

# Prove account 4's balances at the commit after input 8
cargo run -q --bin vme -- prove out/sample.vmei 8 account 4 out/account4.vmep

# The three root signers' public keys, and the SIMULATED vendor's
PIN=43675d1452228913f7dfbe5c7554dd17240a574bf96a00bb631c009834d6ab11,43978b7578faf6637796d9d16a5837bb747363e9d600afc3c9a61a0073741577,da3070680690bd7d785c7ca4bbdf239449cf1f2a4cb6237f89cff53f06aca341
VENDOR=2d4a89c2676cd0731178f6695d7b9a8dda2be272941ce9ccd0c37ab2fa544aeb

# Check the proof against a root signed by 2 of the 3 signers
cargo run -q --bin vme -- check-proof out/sample.vmei out/account4.vmep \
  out/sample-signer0.vmec out/sample-signer1.vmec --signers $PIN

# Prove whether fill 2 is pending at the commit after input 10
cargo run -q --bin vme -- prove out/sample.vmei 10 fill 2 out/fill2.vmep

# Check it with signers 0 and 2, and the SIMULATED allow-list
cargo run -q --bin vme -- check-proof out/sample.vmei out/fill2.vmep \
  out/sample-signer0.vmec out/sample-signer2.vmec --signers $PIN \
  --sim-quotes out/sample.vmeq --sim-allow-list out/sample-allow.txt --sim-vendor-key $VENDOR

# Prove whether account 2's client order id 5 is in the replay window now
cargo run -q --bin vme -- prove out/sample.vmei latest seen 2 orders 5 out/seen.vmep

# Check it
cargo run -q --bin vme -- check-proof out/sample.vmei out/seen.vmep \
  out/sample-signer0.vmec out/sample-signer1.vmec --signers $PIN

# Verify the whole log from scratch; every check goes to out/verify.txt
cargo run -q --bin vme-verify -- out/sample.vmei out/sample-signer0.vmec out/sample-signer1.vmec \
  --output out/sample.vmeo --report out/verify.txt --signers $PIN \
  --sim-quotes out/sample.vmeq --sim-allow-list out/sample-allow.txt --sim-vendor-key $VENDOR

# Print the SIMULATED measurement of the stand-in build file
cargo run -q --bin vme -- sim-measure out/sample-build.txt
```

### Reading the listing

Each line of `out/sample.txt` is one output event: the input sequence
number that caused it, the time in nanoseconds (from the log, never the
wall clock) and the event. An order's id is the sequence number of the
input that created it. The comments in
`crates/engine/examples/sample_log.rs` say what each input does.

### `vme replay`

Prints a short summary: the inputs that have a commit and the final
chain head. `--text` writes the readable listing, and `--expect` checks
the output equals an earlier output log byte for byte.

The example signs each root signer's commit log with a **test-only**
key. A signer with a real key runs `vme replay IN OUT --commits FILE
--sign SEEDFILE`: it replays the log itself, signs only the commits its
own replay makes, and refuses to sign if `--expect` differs.

### `vme prove` and `vme check-proof`

`vme prove IN (SEQ|latest) KEY PROOF` writes a proof that a leaf is, or
is not, in the state at the commit after input SEQ. KEY is one of:

- `account ID`: live and settled balances
- `order ID` (resting), `waiting ID` or `fill ID` (pending)
- `engine`: the engine's counters and last time
- `seen ACCOUNT (orders|liquidator|cancels) CLIENT-ORDER-ID`: a client
  order id the replay window still remembers

`vme check-proof IN PROOF COMMITS... (--signers HEX,HEX,HEX | --no-pin)`
replays IN and requires the commit at the proof's input to be signed by
2 of the 3 signers. It rebuilds that commit's root from the replayed
state, checks the proof against it, and reports what became of the
fills pending at that commit. It exits 1 on any failure and 2 on bad
usage.

**Get the signer keys out of band** and pass them with `--signers`. The
header is written by the operator, so its keys prove only that whoever
wrote the log also named the signers.

The file formats are specified at the top of
`crates/engine/src/codec.rs` and `crates/engine/src/leaf.rs`.

### `vme-verify`

`vme-verify IN COMMITS... (--signers HEX,HEX,HEX | --no-pin) [--output
OUT] [--report FILE]` replays IN from scratch and runs every check in
"The verifier" above. Give each signer's commit log; every commit must
be signed by 2 of the 3 across them.

- Exit 0 if every check passed, 1 if one failed, 2 on bad usage or
  unreadable files. `--report` writes every commit, its signers and
  every failure to a file.
- It reads at most 1 GiB of input log, all in memory.
- Inputs after the last commit are reported, not failed: a running
  market always has some.
- A pass says the logs are consistent, not that a fill is final: read
  the standing line.

The `--sim-*` flags add the SIMULATED allow-list; `vme sim-measure FILE`
prints a file's simulated measurement.

## Test

```
scripts/check.sh       # fmt + clippy -D warnings + ship features + tests + target/ size
```

There is no CI: this script is the gate. It prints a summary and writes
full output to `out/check-*.log`. It runs 256 random cases per property.

### What the randomized tests check

The tests generate random logs of signed orders, cancels, checkpoints,
finalizes and rollbacks, including hostile inputs. After every event, an
independent auditor (`crates/verifier/src/audit.rs`) checks the
invariants:

- the book is never crossed, and no order fills twice;
- quantity is conserved, at price-time priority and the maker's price;
- reduce-only orders only shrink a position;
- each fill is decided once and reversed exactly.

The same logs also check that:

- replay is deterministic, and extreme prices and quantities never
  overflow silently;
- every commit's root covers exactly the engine's state, its chain head
  matches the two logs, and sampled proofs check;
- the verifier accepts an honest log signed by 2 or 3 signers and
  refuses it with fewer;
- arbitrary or corrupted logs, commit logs and proofs never panic, and
  are refused or decode to what was there.

Failing cases are saved in `crates/verifier/tests/proptest-regressions/`
and re-run first.

### Mutation testing

`scripts/mutation_check.sh` plants 159 known bugs in the engine, the
`vme` CLI and the verifier, one at a time, and checks the tests catch
each one. A bug that does not compile is reported as `BROKEN`; a failure
with no failed test (a full disk, say) is `ERROR`, not caught. Sources
are restored afterwards, even on failure.

## Fuzz

```
scripts/soak.sh 50000  # 50 000 cases per property, release build
scripts/fuzz.sh all 600  # 10 minutes per fuzz target (nightly)
```

The soak runs the randomized tests with fresh seeds. It also replays the
sample log in two separate processes and compares the outputs, and
checks that `vme-verify` passes the honest logs and fails one with a
flipped signature bit.

`scripts/fuzz.sh` runs coverage-guided fuzzing with `cargo-fuzz`. It
needs nightly and a one-time setup with network access:
`rustup toolchain install nightly`, `cargo install cargo-fuzz`, and
`(cd fuzz && cargo +nightly fetch)`. The three targets' checks live in
`crates/fuzz` and are unit-tested on stable:

- `decode`: no file decoder panics, and what decodes re-encodes to the
  same bytes.
- `replay_bytes`: arbitrary bytes run through the verifier without
  panicking, and the auditor never disagrees with the engine.
- `ops`: bytes become a config and a stream of signed inputs with edge
  cases. It signs with the test-only keys, since random bytes cannot
  forge a signature.

Crash inputs go to `fuzz/artifacts/<target>/`, and full output to
`out/fuzz-<target>.log`.

## Benchmark

```
scripts/bench.sh           # full run, about 5 minutes plus the build
scripts/bench.sh --quick   # small smoke run into out/bench-quick/
```

A full run replaces `results/*.csv` and
[docs/benchmarks.md](docs/benchmarks.md), but only if it succeeds. It
times, on a seeded synthetic log:

- each input kind, with the signature check and matching timed apart;
- a checkpoint and its commit root against 100 to 60 000 resting orders;
- replay and `vme-verify` throughput.

The numbers come from one laptop, one workload and one build, and are
not a latency claim. The bench signs with the test-only keys through
its own feature, which a normal build never turns on.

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

Replay shows that the operator's results follow from the log, and the
signatures bind the signers to it. Two signers agreeing is still only a
claim until someone replays, and `vme-verify` confirms only the logs it
is given.

The sample and the tests sign with **test-only keys from public seeds**,
which protect nothing. Randomized testing finds bugs; it does not prove
there are none. The project has not been audited.

### Trust in the people involved

- **That anyone ran the code they claim to.** The measurement allow-list
  is a **simulation**, not hardware attestation. A quote has no nonce or
  expiry, and nothing ties a signer's key to the code it runs.
- **That the signers are independent.** 2 of 3 helps only if no party
  holds two keys. A signer that signs without replaying adds nothing.
- **Who the keys belong to.** The operator writes every key into the
  header. Get the real keys out of band. There is no key rotation or
  revocation, and adding an account needs a new log.
- **That the signers' keys are safe.** `vme replay --sign` reads its seed
  from a plain file and wipes its copy in memory on a best-effort basis.
- **That there is one history.** A signer could sign two different
  histories for different parties. `vme-verify` reports such a pair if
  it is given both, but nothing collects them.

### What the operator still controls

- **What goes in the log, and in what order.** Dropped orders are
  invisible, and the engine proves only what follows from the order the
  operator chose.
- **Timestamps.** The operator sets them, and they drive expiry, the
  speed bump and stale fills. One forward jump makes every order in
  flight fail its window and reverts every fill pending over 5 minutes.
- **When orders and cancels run.** A signed order is accepted up to 5
  minutes after its creation time, so it can be held and run at a stale
  price; use short expiries. A cancel can be held, or placed after a
  taker that fills the order first.
- **Rollbacks.** The operator can roll back any fill not yet finalized
  and name either party at fault; the log cannot show whether settlement
  really failed. The users' signed orders behind a rolled-back fill
  cannot be resent with the same client order id for 5 minutes.
- **Checkpoints.** The operator chooses when to send them, so inputs
  after the last one are under no signed commit.
- **The caps.** Small caps in the header let the operator refuse orders
  or cancel remainders while every result still replays correctly. A
  group of accounts can fill the overall cap. The caps bound memory;
  they do not resist denial of service.
- **Liquidations.** The liquidator key can send a reduce-only order for
  any account at any price, and nothing checks margin. An operator that
  holds it can liquidate an account into its own resting orders.

### What a commit or proof shows

- **That a signed root still stands.** A later rollback can undo any fill
  still pending in it. `vme check-proof` reports what became of them in
  the log it is given, but a log cut short can hide a later rollback.
  Rely on settled balances, which hold finalized fills only.
- **Queue position.** A resting-order proof shows a priority number, not
  how many orders are ahead of it. Lots put back by a rollback get a new
  number.
- **A past fill.** Only pending fills are in the tree. Proving an old
  trade needs both full logs.
- **What an absence means.** A proof can show that one key has no leaf:
  an order not resting may still be waiting, filled or cancelled, and may
  rest again after a rollback. There are no range proofs, so "this
  account has no other orders" needs a replay.

### Rules and correctness

- **That the engine is correct.** The verifier replays with the engine
  crate, so it confirms what *this* engine gives on *this* log. The
  auditor catches a bug only where its model of the rules disagrees.
- **That the rules match tPlus or any real venue.** They are a model of
  the author's reading of the public docs; see "Where the tPlus docs
  leave a rule open".
- **That resting orders cannot react during the bump.** Makers can cancel
  while a taker waits out the bump. This is true of any taker delay.
- **Which refusals are final.** Most refusals of a signed input are
  final. `TimestampDecreased`, `Expired` and `OutsideWindow` are judged at
  the input's own time, so the same input can be accepted later.
- **That the quota is generous.** Each account has at most
  `max_recent_orders_per_key` orders, and as many cancels, per 5 minutes.
  A refusal under the quota is final for that order and for any later
  order created no later than it.
- **Economic safety.** No margin, funding or liquidation logic, and no
  risk checks beyond the caps and reduce-only rules.
- **Performance.** `docs/benchmarks.md` reports one run on one laptop
  with a synthetic workload; it is not a latency guarantee.
