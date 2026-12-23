//! The measurements: the only code in the workspace that reads a clock.

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::time::Instant;

use ed25519_dalek::{Signature, VerifyingKey};
use vme_engine::auth::order_message;
use vme_engine::codec::{encode_commit_log, encode_input_log, encode_output_log};
use vme_engine::commit::{engine_root, full_root, sign_commit};
use vme_engine::{
    replay, test_keys, CancelReason, Engine, InputBody, InputEvent, OutputEvent, OutputRecord,
};
use vme_verifier::verify::{verify, CommitLog, Options};

use crate::workload::{self, Workload, DOMAIN};

/// Nanoseconds spent in `f`; its result passes through `black_box`.
#[allow(clippy::disallowed_methods)]
fn time<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let start = Instant::now();
    let out = black_box(f());
    let ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    (out, ns)
}

/// The median cost of one clock read pair around nothing, in
/// nanoseconds: what every sample includes on top of its work.
#[must_use]
pub fn clock_overhead() -> u64 {
    let mut samples: Vec<u64> = (0..10_000).map(|_| time(|| ()).1).collect();
    crate::stats::median(&mut samples).unwrap_or(0)
}

/// What kind of input, and what happened to it, for the apply table.
#[must_use]
pub fn classify(ev: &InputEvent, out: &[OutputRecord]) -> String {
    let refused = out.iter().find_map(|r| match r.event {
        OutputEvent::Rejected { reason } => Some(reason),
        _ => None,
    });
    let what = match ev.body {
        InputBody::NewOrder(..) => "new order",
        InputBody::Cancel(..) => "cancel",
        InputBody::Tick => return "tick".into(),
        InputBody::Checkpoint => return "checkpoint".into(),
        InputBody::Finalize { .. } => return "finalize".into(),
        InputBody::Rollback { .. } => return "rollback".into(),
    };
    if let Some(reason) = refused {
        return format!("{what}: refused ({reason:?})");
    }
    if what == "cancel" {
        return what.into();
    }
    let prices: BTreeSet<_> = out
        .iter()
        .filter_map(|r| match &r.event {
            OutputEvent::Trade(t) => Some(t.price),
            _ => None,
        })
        .collect();
    let self_trade = out.iter().any(|r| {
        matches!(
            r.event,
            OutputEvent::Cancelled {
                reason: CancelReason::SelfTradeMaker | CancelReason::SelfTradeTaker,
                ..
            }
        )
    });
    let rested = out
        .iter()
        .any(|r| matches!(r.event, OutputEvent::Rested { .. }));
    match prices.len() {
        0 if self_trade => "new order: self-trade cancel",
        0 if rested => "new order: rests",
        0 => "new order: cancelled unfilled",
        1 => "new order: trades at 1 price",
        _ => "new order: trades at 2+ prices",
    }
    .into()
}

/// `Engine::apply` latency on every input of `w`, by [`classify`], after
/// one untimed warm-up pass.
#[must_use]
pub fn apply_latency(w: &Workload) -> BTreeMap<String, Vec<u64>> {
    let mut out = Vec::new();
    let mut warm = Engine::new(&w.header);
    for ev in &w.events {
        out.clear();
        warm.apply(ev, &mut out);
    }
    let mut eng = Engine::new(&w.header);
    let mut samples: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for ev in &w.events {
        out.clear();
        let ((), ns) = time(|| eng.apply(ev, &mut out));
        samples.entry(classify(ev, &out)).or_default().push(ns);
    }
    samples
}

/// One input kind's [`Engine::check`] and [`Engine::apply_checked`] timings.
#[derive(Clone, Debug, Default)]
pub struct Split {
    /// Nanoseconds in `check`: ranges, registry, signer, expiry, window,
    /// signature.
    pub check: Vec<u64>,
    /// Nanoseconds in `apply_checked`: seen-set, caps, matching.
    pub apply: Vec<u64>,
}

/// `check` and `apply_checked` latency on every input of `w`, by
/// [`classify`], after one untimed warm-up pass.
#[must_use]
pub fn split_latency(w: &Workload) -> BTreeMap<String, Split> {
    let mut out = Vec::new();
    let mut warm = Engine::new(&w.header);
    for ev in &w.events {
        out.clear();
        warm.apply(ev, &mut out);
    }
    let mut eng = Engine::new(&w.header);
    let mut samples: BTreeMap<String, Split> = BTreeMap::new();
    for ev in &w.events {
        out.clear();
        let (checked, check_ns) = time(|| eng.check(black_box(ev)));
        let ((), apply_ns) = time(|| eng.apply_checked(&checked, &mut out));
        let s = samples.entry(classify(ev, &out)).or_default();
        s.check.push(check_ns);
        s.apply.push(apply_ns);
    }
    samples
}

/// Signature-check timings, and how many checks failed.
#[derive(Clone, Debug, Default)]
pub struct Signatures {
    /// Nanoseconds per passing check.
    pub samples: Vec<u64>,
    /// Checks that failed or had no key; the run refuses a nonzero count.
    pub failed: u64,
}

/// `verify_strict` on the order message of every account-signed order in
/// `w`.
#[must_use]
pub fn signature_latency(w: &Workload) -> Signatures {
    let keys: BTreeMap<_, VerifyingKey> = w
        .header
        .header()
        .accounts
        .iter()
        .filter_map(|(a, k)| Some((*a, VerifyingKey::from_bytes(k).ok()?)))
        .collect();
    let mut s = Signatures::default();
    for ev in &w.events {
        let InputBody::NewOrder(o, sig) = &ev.body else {
            continue;
        };
        let Some(key) = keys.get(&o.account) else {
            s.failed = s.failed.saturating_add(1);
            continue;
        };
        let sig = Signature::from_bytes(&sig.0);
        let (ok, ns) = time(|| {
            key.verify_strict(&order_message(DOMAIN, black_box(o)), &sig)
                .is_ok()
        });
        if ok {
            s.samples.push(ns);
        } else {
            s.failed = s.failed.saturating_add(1);
        }
    }
    s
}

/// One commit measurement at one book size.
#[derive(Clone, Debug)]
pub struct CommitCost {
    /// Resting orders in the book.
    pub resting: u64,
    /// Seen-set entries.
    pub seen: u64,
    /// Leaves in the commit tree.
    pub leaves: u64,
    /// `Checkpoint` through `Engine::apply`.
    pub checkpoint: Vec<u64>,
    /// The commit root from the kept tree, as `replay` computes it, with
    /// `ORDERS_PER_ROUND` new orders since the last.
    pub commit_root: Vec<u64>,
    /// The same root rebuilt from every leaf, as `vme-verify` computes it.
    pub full_root: Vec<u64>,
}

/// New orders between two checkpoints of `commit_cost`.
pub const ORDERS_PER_ROUND: u64 = 10;

/// Builds a book of `resting` orders, then `rounds` times adds
/// `ORDERS_PER_ROUND` orders and times a checkpoint and its commit root,
/// both ways, after one warm-up round.
pub fn commit_cost(resting: u64, rounds: u64) -> Result<CommitCost, String> {
    let more = rounds.saturating_add(1).saturating_mul(ORDERS_PER_ROUND);
    let w = workload::deep_book(workload::SEED, resting, more)?;
    let start = usize::try_from(resting).map_err(|_| "bench: book too large".to_owned())?;
    let (book, rest) = w.events.split_at_checked(start).unwrap_or((&w.events, &[]));
    let mut eng = Engine::new(&w.header);
    let mut out = Vec::new();
    for ev in book {
        eng.apply(ev, &mut out);
    }
    let per_round = usize::try_from(ORDERS_PER_ROUND).unwrap_or(1);
    let mut batches = rest.chunks(per_round);
    let mut ts = book.last().map_or(0, |e| e.ts.0);
    let mut result = CommitCost {
        resting: u64::try_from(eng.state().book.len()).unwrap_or(u64::MAX),
        seen: u64::try_from(eng.seen().len()).unwrap_or(u64::MAX),
        leaves: 0,
        checkpoint: Vec::new(),
        commit_root: Vec::new(),
        full_root: Vec::new(),
    };
    for round in 0..=rounds {
        let batch = batches.next().unwrap_or_default();
        out.clear();
        for ev in batch {
            eng.apply(ev, &mut out);
        }
        if out.iter().any(|r| {
            matches!(
                r.event,
                OutputEvent::Rejected { .. } | OutputEvent::Cancelled { .. }
            )
        }) {
            return Err(format!("bench: an order of round {round} did not rest"));
        }
        ts = batch.last().map_or(ts, |e| e.ts.0).saturating_add(1_000);
        let end = InputEvent {
            ts: vme_engine::Ts(ts),
            body: InputBody::Checkpoint,
        };
        out.clear();
        let ((), end_ns) = time(|| eng.apply(&end, &mut out));
        if !out
            .iter()
            .any(|r| matches!(r.event, OutputEvent::Checkpointed { .. }))
        {
            return Err(format!("bench: checkpoint {round} was refused"));
        }
        // Alternate which root is timed first, so neither always runs on
        // warm caches.
        let mut full_ns = 0;
        if round & 1 == 1 {
            full_ns = time(|| full_root(black_box(&eng))).1;
        }
        let ((_, leaves), root_ns) = time(|| engine_root(black_box(&mut eng)));
        if round & 1 == 0 {
            full_ns = time(|| full_root(black_box(&eng))).1;
        }
        result.leaves = leaves;
        if round > 0 {
            result.checkpoint.push(end_ns);
            result.commit_root.push(root_ns);
            result.full_root.push(full_ns);
        }
    }
    Ok(result)
}

/// Whole-log throughput: `replay`, and `verify` with two signers' commit
/// logs, the output log and pinned keys; `runs` timings of each.
#[derive(Clone, Debug)]
pub struct Throughput {
    /// Inputs in the log.
    pub inputs: u64,
    /// Nanoseconds per `replay` run.
    pub replay: Vec<u64>,
    /// Nanoseconds per `verify` run.
    pub verify: Vec<u64>,
}

/// # Errors
/// If the log does not replay or does not verify.
pub fn throughput(w: &Workload, runs: u64) -> Result<Throughput, String> {
    let bytes = encode_input_log(&w.header, &w.events);
    let r = replay(&bytes).map_err(|e| format!("bench log does not replay: {e:?}"))?;
    let output = encode_output_log(&r.output);
    let logs: Vec<Vec<u8>> = [0, 1]
        .map(|i| {
            let key = test_keys::signer(i);
            let signed: Vec<_> = r
                .commits
                .iter()
                .map(|c| sign_commit(&key, DOMAIN, *c))
                .collect();
            encode_commit_log(&signed)
        })
        .into();
    let given: Vec<CommitLog<'_>> = logs
        .iter()
        .map(|b| CommitLog {
            name: "bench",
            bytes: b,
        })
        .collect();
    let opts = Options {
        signers: Some([0, 1, 2].map(|i| test_keys::signer(i).verifying_key().to_bytes())),
        output: Some(&output),
        sim: None,
    };
    let mut t = Throughput {
        inputs: u64::try_from(w.events.len()).unwrap_or(u64::MAX),
        replay: Vec::new(),
        verify: Vec::new(),
    };
    for _ in 0..runs {
        let (r, ns) = time(|| replay(black_box(&bytes)));
        r.map_err(|e| format!("bench log does not replay: {e:?}"))?;
        t.replay.push(ns);
        let (report, ns) = time(|| verify(&bytes, &given, opts));
        let report = report.map_err(|e| format!("bench log does not verify: {e:?}"))?;
        if !report.passed() {
            return Err(format!(
                "bench log fails verification: {:?}",
                report.failures.first()
            ));
        }
        t.verify.push(ns);
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The split times every input once, in the same kinds as the whole
    /// `apply` table.
    #[test]
    fn split_covers_every_input_like_apply() {
        let w = workload::market(workload::SEED, 400).unwrap();
        let whole = apply_latency(&w);
        let split = split_latency(&w);
        assert_eq!(
            whole.keys().collect::<Vec<_>>(),
            split.keys().collect::<Vec<_>>()
        );
        for (kind, s) in &split {
            assert_eq!(s.check.len(), whole[kind].len());
            assert_eq!(s.apply.len(), whole[kind].len());
        }
        let total: usize = split.values().map(|s| s.apply.len()).sum();
        assert_eq!(total, w.events.len());
    }
}
