//! Replay: rebuild everything from an input log alone, with the hash chain
//! and a commit after every checkpoint.

use crate::auth::ValidHeader;
use crate::codec::{decode_input_log, encode_output_record};
use crate::commit::{checkpoint_of, engine_root, genesis, link, Commit};
use crate::engine::Engine;
use crate::event::{DecodeError, InputEvent, OutputEvent, OutputRecord};
use crate::merkle::Hash;
use crate::par;

/// Inputs decoded and checked together before they are applied in order.
const BLOCK: usize = 4096;

/// The result of replaying an input log.
#[derive(Clone, Debug)]
pub struct Replay {
    /// The header the log starts with.
    pub header: ValidHeader,
    /// The engine after the last input event.
    pub engine: Engine,
    /// Every output record, in order.
    pub output: Vec<OutputRecord>,
    /// One unsigned commit per accepted `Checkpoint`, in input order.
    pub commits: Vec<Commit>,
    /// The chain head after the last well-formed input record.
    pub chain_head: Hash,
}

/// One well-formed input, as [`replay_with`] reports it.
#[derive(Clone, Copy, Debug)]
pub struct Step<'a> {
    /// The engine after the input.
    pub engine: &'a Engine,
    /// The input's sequence number.
    pub input_seq: u64,
    /// The input.
    pub event: &'a InputEvent,
    /// The output records it caused.
    pub outputs: &'a [OutputRecord],
    /// The commit it caused, if it was a checkpoint.
    pub commit: Option<&'a Commit>,
}

/// Decodes an input log and runs every event through a fresh engine. A
/// malformed record ends the replay with an `InputMalformed` record.
pub fn replay(input: &[u8]) -> Result<Replay, DecodeError> {
    replay_with(input, |_| {})
}

/// Like [`replay`], but calls `on_step` after each well-formed input,
/// before the next one.
pub fn replay_with(input: &[u8], on_step: impl FnMut(Step<'_>)) -> Result<Replay, DecodeError> {
    replay_blocks(input, BLOCK, on_step)
}

/// Replays `block` inputs at a time: checks a block on several threads,
/// then applies it in order.
fn replay_blocks(
    input: &[u8],
    block: usize,
    mut on_step: impl FnMut(Step<'_>),
) -> Result<Replay, DecodeError> {
    let (header, mut records) = decode_input_log(input)?;
    let mut chain_head = genesis(records.header_bytes());
    let mut engine = Engine::new(&header);
    let mut output = Vec::new();
    let mut commits = Vec::new();
    let mut out_bytes = Vec::new();
    let block = block.max(1);
    let mut inputs: Vec<(InputEvent, &[u8])> = Vec::with_capacity(block);
    loop {
        inputs.clear();
        let mut malformed = None;
        while inputs.len() < block {
            match records.next_with_bytes() {
                Some((Ok(ev), bytes)) => inputs.push((ev, bytes)),
                Some((Err(error), _)) => {
                    malformed = Some(error);
                    break;
                }
                None => break,
            }
        }
        let checked = par::map(&inputs, |(ev, _)| engine.check(ev));
        for ((ev, bytes), checked) in inputs.iter().zip(&checked) {
            let input_seq = engine.next_input_seq();
            let first = output.len();
            // Apply only a verdict made for this very event.
            let fresh;
            let checked = if std::ptr::eq(checked.event(), ev) {
                checked
            } else {
                fresh = engine.check(ev);
                &fresh
            };
            engine.apply_checked(checked, &mut output);
            let caused = output.get(first..).unwrap_or_default();
            out_bytes.clear();
            for rec in caused {
                encode_output_record(&mut out_bytes, rec);
            }
            chain_head = link(&chain_head, bytes, &out_bytes);
            let commit = checkpoint_of(caused).map(|checkpoint| {
                let (root, leaf_count) = engine_root(&mut engine);
                Commit {
                    input_seq,
                    checkpoint,
                    leaf_count,
                    root,
                    chain_head,
                }
            });
            on_step(Step {
                engine: &engine,
                input_seq,
                event: ev,
                outputs: caused,
                commit: commit.as_ref(),
            });
            commits.extend(commit);
        }
        if let Some(error) = malformed {
            output.push(OutputRecord {
                input_seq: engine.next_input_seq(),
                ts: engine.last_ts(),
                event: OutputEvent::InputMalformed { error },
            });
            break;
        }
        if inputs.len() < block {
            break;
        }
    }
    Ok(Replay {
        header,
        engine,
        output,
        commits,
        chain_head,
    })
}

/// Decode and replay tests, and the chain, commits and proofs on a real run.
#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use crate::codec::{
        decode_input_log, decode_proof, encode_input_log, encode_output_log, encode_proof,
        FORMAT_VERSION,
    };
    use crate::commit::{full_root, prove, standing, Commit, Standing};
    use crate::leaf::{Answer, Leaf, LeafKey};
    use crate::test_util::{cancel, config, header, liquidation, new_order, sign_at};
    use crate::{
        AccountId, DecodeErrorKind, Engine, Fault, FillId, InputBody, InputEvent, OrderKind,
        OutputEvent, OutputRecord, RejectReason, RevertReason, SelfTradePolicy, Side, Trade, Ts,
        ValidHeader, STALE_FILL_NS,
    };
    use std::collections::BTreeMap;
    use OrderKind::{Ioc, Limit, ReduceOnlyIoc};
    use Side::{Buy, Sell};

    /// A signed event; the client order id is the timestamp, so ids are
    /// unique within each sample.
    fn ev(ts: u64, body: InputBody) -> InputEvent {
        InputEvent {
            ts: Ts(ts),
            body: sign_at(ts, ts, body),
        }
    }

    /// A log that uses every input type and enum value, with a speed bump.
    fn sample() -> (ValidHeader, Vec<InputEvent>) {
        let events = vec![
            ev(0, new_order(1, Sell, Limit, 101, 5)),
            ev(10, new_order(2, Sell, Limit, 100, 3)),
            ev(20, new_order(3, Buy, Limit, 99, 4)),
            ev(30, new_order(4, Buy, Limit, 101, 6)),
            ev(2_000, InputBody::Tick),
            ev(2_010, new_order(4, Sell, ReduceOnlyIoc, 99, 10)),
            ev(2_015, liquidation(4, Sell, 99, 10)),
            ev(2_020, InputBody::Checkpoint),
            ev(2_100, new_order(5, Sell, Ioc, 90, 2)),
            ev(3_200, InputBody::Checkpoint),
            ev(3_300, InputBody::Finalize { fill: FillId(0) }),
            ev(
                3_400,
                InputBody::Rollback {
                    fill: FillId(1),
                    at_fault: Fault::Maker,
                },
            ),
            ev(3_500, cancel(1, 0)),
            ev(
                3_550,
                InputBody::Rollback {
                    fill: FillId(2),
                    at_fault: Fault::Taker,
                },
            ),
            ev(3_000, InputBody::Tick),
        ];
        (header(config(1_000, SelfTradePolicy::CancelMaker)), events)
    }

    #[test]
    fn input_log_round_trips() {
        let (cfg, events) = sample();
        let bytes = encode_input_log(&cfg, &events);
        let (decoded, records) = decode_input_log(&bytes).unwrap();
        assert_eq!(decoded, cfg);
        let decoded: Vec<_> = records.collect::<Result<_, _>>().unwrap();
        assert_eq!(decoded, events);
    }

    #[test]
    fn header_errors_are_reported_not_panicked() {
        // One registered account, so every cap may be as low as 1.
        let cfg = crate::test_keys::header(
            config(1_000, SelfTradePolicy::CancelMaker),
            crate::test_util::DOMAIN,
            &[1],
        );
        let good = encode_input_log(&cfg.validate().unwrap(), &[]);
        let kind = |bytes: &[u8]| replay(bytes).err().map(|e| e.kind);
        let error = |bytes: &[u8]| replay(bytes).err().map(|e| (e.offset, e.kind));

        assert_eq!(kind(&[]), Some(DecodeErrorKind::Truncated));
        assert_eq!(kind(b"VMEX\x01"), Some(DecodeErrorKind::BadMagic));
        for other in [FORMAT_VERSION - 1, FORMAT_VERSION + 1] {
            let mut version = good.clone();
            version[4] = other;
            assert_eq!(kind(&version), Some(DecodeErrorKind::UnsupportedVersion));
        }
        // speed_bump_ns is bytes 21..29; one over the 100 ms limit fails.
        let mut bump = good.clone();
        bump[21..29].copy_from_slice(&(crate::MAX_SPEED_BUMP_NS + 1).to_le_bytes());
        // Each error names the bad field's offset.
        assert_eq!(error(&bump), Some((21, DecodeErrorKind::BadConfig)));
        let mut stp = good.clone();
        stp[29] = 9; // self_trade byte, right after speed_bump_ns
        assert_eq!(error(&stp), Some((29, DecodeErrorKind::BadEnumValue)));
        // Caps: max_open_orders 30..38, max_pending_fills 38..46,
        // max_reverts 46..54. Each must be in 1..=its hard limit.
        let caps = [
            (30..38, crate::MAX_OPEN_ORDERS_LIMIT),
            (38..46, crate::MAX_PENDING_FILLS_LIMIT),
            (46..54, crate::MAX_REVERTS_LIMIT),
        ];
        for (range, limit) in caps {
            for (v, ok) in [
                (0, false),
                (1, true),
                (limit, true),
                (limit + 1, false),
                (u64::MAX, false),
            ] {
                let mut h = good.clone();
                // Per-account cap 1, so it never exceeds max_open_orders and
                // only the field under test decides the result.
                h[54..62].copy_from_slice(&1u64.to_le_bytes());
                h[range.clone()].copy_from_slice(&v.to_le_bytes());
                let want = (!ok).then_some((range.start as u64, DecodeErrorKind::BadConfig));
                assert_eq!(error(&h), want, "cap at {range:?} = {v}");
            }
        }
        // max_open_orders_per_account 54..62 must be in 1..=max_open_orders.
        for (v, ok) in [
            (0, false),
            (1, true),
            (cfg.config.max_open_orders, true),
            (cfg.config.max_open_orders + 1, false),
        ] {
            let mut h = good.clone();
            h[54..62].copy_from_slice(&v.to_le_bytes());
            let want = (!ok).then_some((54, DecodeErrorKind::BadConfig));
            assert_eq!(error(&h), want, "per-account cap = {v}");
        }
        // max_recent_orders_per_key 62..70: 1..=MAX_SEEN_LIMIT / (3 × 1).
        for (v, want) in [
            (0, Some((62, DecodeErrorKind::BadConfig))),
            (1, None),
            (crate::MAX_SEEN_LIMIT / 3, None),
            (
                crate::MAX_SEEN_LIMIT / 3 + 1,
                Some((214, DecodeErrorKind::BadRegistry)),
            ),
        ] {
            let mut h = good.clone();
            h[62..70].copy_from_slice(&v.to_le_bytes());
            assert_eq!(error(&h), want, "seen quota = {v}");
        }
        // deployment 70..78, market 78..86, liquidator 86..118, signers 118..214,
        // account count 214..218, then 40-byte (account, key) entries.
        assert_eq!(good.len(), 218 + 40);
        assert_eq!(crate::codec::REGISTRY_AT, 218);
        let mut identity = [0u8; 32];
        identity[0] = 1; // a small-order (weak) key
        let mut weak_liq = good.clone();
        weak_liq[86..118].copy_from_slice(&identity);
        assert_eq!(error(&weak_liq), Some((86, DecodeErrorKind::BadKey)));
        let mut weak_op = good.clone();
        weak_op[118..150].copy_from_slice(&identity);
        assert_eq!(error(&weak_op), Some((118, DecodeErrorKind::BadKey)));
        let mut weak_acct = good.clone();
        weak_acct[226..258].copy_from_slice(&identity);
        assert_eq!(error(&weak_acct), Some((226, DecodeErrorKind::BadKey)));
        // The account reusing the liquidator's or signer 0's key; signer 0
        // reusing the liquidator's.
        let mut dup = good.clone();
        dup.copy_within(86..118, 226);
        assert_eq!(error(&dup), Some((226, DecodeErrorKind::BadKey)));
        let mut dup_op = good.clone();
        dup_op.copy_within(118..150, 226);
        assert_eq!(error(&dup_op), Some((226, DecodeErrorKind::BadKey)));
        let mut op_liq = good.clone();
        op_liq.copy_within(86..118, 118);
        assert_eq!(error(&op_liq), Some((118, DecodeErrorKind::BadKey)));
        // The third signer: weak, or the first signer's key again.
        let mut weak_s2 = good.clone();
        weak_s2[182..214].copy_from_slice(&identity);
        assert_eq!(error(&weak_s2), Some((182, DecodeErrorKind::BadKey)));
        let mut s2_is_s0 = good.clone();
        s2_is_s0.copy_within(118..150, 182);
        assert_eq!(error(&s2_is_s0), Some((182, DecodeErrorKind::BadKey)));
        // Count 0, or above MAX_ACCOUNTS_LIMIT, is refused before any entry
        // is read; a huge count does not allocate.
        let over = u32::try_from(crate::MAX_ACCOUNTS_LIMIT + 1).unwrap();
        for n in [0u32, over, u32::MAX] {
            let mut h = good.clone();
            h[214..218].copy_from_slice(&n.to_le_bytes());
            assert_eq!(
                error(&h),
                Some((214, DecodeErrorKind::BadRegistry)),
                "count {n}"
            );
        }
        // A count larger than the entries present is a truncation, at the
        // first missing entry.
        let mut short = good.clone();
        short[214..218].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(error(&short), Some((258, DecodeErrorKind::Truncated)));
        assert!(replay(&good).unwrap().output.is_empty());
    }

    #[test]
    fn registry_entries_must_be_strictly_increasing() {
        let cfg = config(0, SelfTradePolicy::default());
        let two = crate::test_keys::header(cfg, crate::test_util::DOMAIN, &[1, 2]);
        let good = encode_input_log(&two.validate().unwrap(), &[]);
        assert!(replay(&good).is_ok());
        let error = |bytes: &[u8]| replay(bytes).err().map(|e| (e.offset, e.kind));
        // Swap the two entries (218..258 and 258..298): ids 2 then 1.
        let mut swapped = good.clone();
        swapped[218..258].copy_from_slice(&good[258..298]);
        swapped[258..298].copy_from_slice(&good[218..258]);
        assert_eq!(error(&swapped), Some((258, DecodeErrorKind::BadRegistry)));
        // The same id twice.
        let mut dup = good.clone();
        dup[258..266].copy_from_slice(&good[218..226]);
        assert_eq!(error(&dup), Some((258, DecodeErrorKind::BadRegistry)));
        // Two accounts with the same key: the second is reported.
        let mut same_key = good.clone();
        same_key.copy_within(226..258, 266);
        assert_eq!(error(&same_key), Some((266, DecodeErrorKind::BadKey)));
    }

    #[test]
    fn malformed_record_ends_replay_with_an_error_event() {
        let cfg = header(config(0, SelfTradePolicy::default()));
        let mut bytes = encode_input_log(&cfg, &[ev(1, new_order(1, Sell, Limit, 100, 1))]);
        let bad_at = bytes.len() as u64;
        bytes.push(0xEE); // unknown tag
        bytes.extend_from_slice(&[0; 8]);
        let r = replay(&bytes).unwrap();
        // The good event before it still counts.
        assert_eq!(r.engine.state().book.orders().count(), 1);
        let last = r.output.last().unwrap();
        assert_eq!(
            last.event,
            OutputEvent::InputMalformed {
                error: DecodeError {
                    offset: bad_at,
                    kind: DecodeErrorKind::UnknownTag
                }
            }
        );
        assert_eq!(last.input_seq, 1);
    }

    #[test]
    fn bad_enum_value_in_record_is_reported() {
        let cfg = header(config(0, SelfTradePolicy::default()));
        let good = encode_input_log(&cfg, &[ev(1, new_order(1, Sell, Limit, 100, 1))]);
        let header_len = encode_input_log(&cfg, &[]).len();
        // tag, ts, account, then the signer, side and kind bytes.
        for field in 0..3 {
            let mut bytes = good.clone();
            bytes[header_len + 1 + 8 + 8 + field] = 7;
            let r = replay(&bytes).unwrap();
            assert!(matches!(
                r.output.as_slice(),
                [OutputRecord { event: OutputEvent::InputMalformed { error }, .. }]
                    if error.kind == DecodeErrorKind::BadEnumValue
            ));
        }
    }

    #[test]
    fn truncation_at_every_byte_never_panics() {
        let (cfg, events) = sample();
        let bytes = encode_input_log(&cfg, &events);
        let header_len = encode_input_log(&cfg, &[]).len();
        let full = replay(&bytes).unwrap();
        for cut in 0..bytes.len() {
            match replay(&bytes[..cut]) {
                Err(e) => assert!(cut < header_len, "header error at cut {cut}: {e:?}"),
                Ok(r) => {
                    assert!(cut >= header_len);
                    // Whatever was replayed is a prefix of the full replay,
                    // except for a final InputMalformed record.
                    let mut out = r.output.clone();
                    if let Some(OutputRecord {
                        event: OutputEvent::InputMalformed { error },
                        ..
                    }) = out.last()
                    {
                        assert_eq!(error.kind, DecodeErrorKind::Truncated);
                        out.pop();
                    }
                    assert_eq!(out[..], full.output[..out.len()], "cut {cut}");
                }
            }
        }
    }

    #[test]
    fn replay_is_deterministic_and_matches_direct_application() {
        let (cfg, events) = sample();
        let bytes = encode_input_log(&cfg, &events);
        let a = replay(&bytes).unwrap();
        let b = replay(&bytes).unwrap();
        assert_eq!(encode_output_log(&a.output), encode_output_log(&b.output));
        assert_eq!(a.engine.state(), b.engine.state());

        let mut eng = Engine::new(&cfg);
        let mut out = Vec::new();
        for e in &events {
            eng.apply(e, &mut out);
        }
        assert_eq!(out, a.output);
        assert_eq!(eng.state(), a.engine.state());
        // One output record per rejected event, never silence.
        assert_eq!(
            a.output.last().map(|r| r.event),
            Some(OutputEvent::Rejected {
                reason: RejectReason::TimestampDecreased
            })
        );
    }

    /// Any block size gives what applying each event in turn gives, with a
    /// bad signature and a malformed record past a block boundary.
    #[test]
    fn every_block_size_replays_like_applying_each_event() {
        let (cfg, mut events) = sample();
        let mut forged = ev(3_600, new_order(2, Buy, Limit, 101, 1));
        if let InputBody::NewOrder(_, sig) = &mut forged.body {
            sig.0[5] ^= 1;
        }
        events.insert(9, forged);
        let mut bytes = encode_input_log(&cfg, &events);
        bytes.push(0xEE);
        let whole = replay(&bytes).unwrap();
        let mut eng = Engine::new(&cfg);
        let mut out = Vec::new();
        for e in &events {
            eng.apply(e, &mut out);
        }
        assert!(out.iter().any(|r| r.event
            == OutputEvent::Rejected {
                reason: RejectReason::BadSignature
            }));
        assert_eq!(whole.output[..out.len()], out[..]);
        assert!(matches!(
            whole.output.last().unwrap().event,
            OutputEvent::InputMalformed { .. }
        ));
        for block in [1, 2, 3, 7, 9, 10, 16, 100] {
            let mut steps = 0;
            let r = replay_blocks(&bytes, block, |_| steps += 1).unwrap();
            assert_eq!(r.output, whole.output, "block {block}");
            assert_eq!(r.commits, whole.commits, "block {block}");
            assert_eq!(r.chain_head, whole.chain_head, "block {block}");
            assert_eq!(r.engine.state(), eng.state(), "block {block}");
            assert_eq!(steps, events.len(), "block {block}");
        }
    }

    #[test]
    fn output_timestamps_never_decrease_except_for_rejected_events() {
        let (cfg, events) = sample();
        let r = replay(&encode_input_log(&cfg, &events)).unwrap();
        let mut last = 0;
        for rec in &r.output {
            if matches!(rec.event, OutputEvent::Rejected { .. }) {
                continue;
            }
            assert!(rec.ts.0 >= last, "{rec:?} after ts {last}");
            last = rec.ts.0;
        }
    }

    /// The sample, a sell that fills against seq 3's rematched bid, and two
    /// checkpoints: one with that fill pending, and one late enough that it
    /// goes stale first.
    fn sample_with_commits() -> (ValidHeader, Vec<InputEvent>) {
        let (h, mut events) = sample();
        events.push(ev(3_560, new_order(5, Sell, Limit, 101, 1)));
        events.push(ev(4_600, InputBody::Checkpoint));
        events.push(ev(5_000 + STALE_FILL_NS, InputBody::Checkpoint));
        (h, events)
    }

    /// Each fill's balance change: (buyer, seller, lots, notional).
    fn delta(t: &Trade) -> (AccountId, AccountId, i128, i128) {
        let (b, s) = match t.taker_side {
            Side::Buy => (t.taker_account, t.maker_account),
            Side::Sell => (t.maker_account, t.taker_account),
        };
        let lots = i128::from(t.qty.0);
        (b, s, lots, lots * i128::from(t.price.0))
    }

    /// Adds `sign` times a fill's change to (position, quote) per account.
    fn add(acc: &mut BTreeMap<AccountId, (i128, i128)>, t: &Trade, sign: i128) {
        let (b, s, lots, notional) = delta(t);
        if b == s {
            return;
        }
        let e = acc.entry(b).or_default();
        *e = (e.0 + sign * lots, e.1 - sign * notional);
        let e = acc.entry(s).or_default();
        *e = (e.0 - sign * lots, e.1 + sign * notional);
    }

    /// Standing as the sample's inputs say: fill 0 is finalized at 10,
    /// fill 1 rolled back at 11 (maker), fill 2 at 13 (taker, with its
    /// match), and whatever is still pending at 16 goes stale at 17.
    #[test]
    fn standing_follows_each_fill() {
        let (h, events) = sample_with_commits();
        let mut pending_at_16 = Vec::new();
        let r = replay_with(&encode_input_log(&h, &events), |s| {
            if s.input_seq == 16 {
                pending_at_16 = s.engine.pending_fills().collect();
            }
        })
        .unwrap();
        let seqs: Vec<u64> = r.commits.iter().map(|c| c.input_seq).collect();
        assert_eq!(seqs, [7, 9, 16, 17]);
        assert_eq!(
            standing(&r.output, FillId(0)),
            Some(Standing::Final { at_seq: 10 })
        );
        assert_eq!(
            standing(&r.output, FillId(1)),
            Some(Standing::RolledBack {
                at_seq: 11,
                reason: RevertReason::MakerAtFault
            })
        );
        assert_eq!(
            standing(&r.output, FillId(2)),
            Some(Standing::RolledBack {
                at_seq: 13,
                reason: RevertReason::TakerAtFault
            })
        );
        assert!(!pending_at_16.is_empty());
        for f in pending_at_16 {
            let stale = Standing::RolledBack {
                at_seq: 17,
                reason: RevertReason::Stale,
            };
            assert_eq!(standing(&r.output, f), Some(stale));
        }
        assert_eq!(standing(&r.output, FillId(999)), None);
    }

    /// A decision counts once the first certified commit at or after it
    /// covers it: fill 0 is finalized at 10, and the commits follow at 16
    /// and 17.
    #[test]
    fn a_decision_counts_once_a_certified_commit_covers_it() {
        use crate::commit::{certified_standings, sign_commit, CertifiedStanding};
        let (h, events) = sample_with_commits();
        let r = replay(&encode_input_log(&h, &events)).unwrap();
        let dom = h.header().domain;
        let signed_by = |i: u64, skip: &[u64]| -> Vec<_> {
            let key = crate::test_keys::signer(i);
            r.commits
                .iter()
                .filter(|c| !skip.contains(&c.input_seq))
                .map(|c| sign_commit(&key, dom, *c))
                .collect()
        };
        let all = [true; 3];
        let at = |logs: &[Vec<_>], counts: &[bool; 3], fill| {
            certified_standings(&h, &r.output, &r.commits, logs, counts, &[FillId(fill)])
                .pop()
                .flatten()
                .unwrap()
        };
        let fin = standing(&r.output, FillId(0)).unwrap();
        let decided = |commit_seq| CertifiedStanding::Decided {
            standing: fin,
            commit_seq,
        };
        let two = [signed_by(0, &[]), signed_by(1, &[])];
        assert_eq!(at(&two, &all, 0), decided(16));
        let none_made = &[FillId(999)];
        let made = certified_standings(&h, &r.output, &r.commits, &two, &all, none_made);
        assert_eq!(made, [None]);
        // Commits only up to input 9: the decision at 10 has none yet.
        let early = certified_standings(&h, &r.output, &r.commits[..2], &two, &all, &[FillId(0)]);
        assert_eq!(early, [Some(CertifiedStanding::NotCommitted(fin))]);
        // Signer 1 skipped commit 16: commit 17 covers it instead.
        let short = [signed_by(0, &[]), signed_by(1, &[16])];
        assert_eq!(at(&short, &all, 0), decided(17));
        let none = [signed_by(0, &[]), signed_by(1, &[16, 17])];
        assert_eq!(at(&none, &all, 0), CertifiedStanding::Uncertified(fin));
        // Signer 1 does not count.
        assert_eq!(
            at(&two, &[true, false, true], 0),
            CertifiedStanding::Uncertified(fin)
        );
        // Signer 2 signed another commit for input 16: 16 is not certified.
        let c = r.commits.iter().find(|c| c.input_seq == 16).unwrap();
        let lie = Commit {
            root: [0xee; 32],
            ..*c
        };
        let liar = vec![sign_commit(&crate::test_keys::signer(2), dom, lie)];
        let three = [two[0].clone(), two[1].clone(), liar];
        assert_eq!(at(&three, &all, 0), decided(17));
    }

    /// Live balances move by each trade and back by each revert; settled
    /// ones by each finalize. Both are worked out here from the outputs.
    #[test]
    fn balances_follow_the_fills_exactly() {
        let (h, events) = sample_with_commits();
        let mut eng = Engine::new(&h);
        let mut out = Vec::new();
        let mut trades = BTreeMap::new();
        let mut live = BTreeMap::new();
        let mut settled = BTreeMap::new();
        let (mut finals, mut reverts) = (0, 0);
        for e in &events {
            let first = out.len();
            eng.apply(e, &mut out);
            for rec in &out[first..] {
                match rec.event {
                    OutputEvent::Trade(t) => {
                        trades.insert(t.fill, t);
                        add(&mut live, &t, 1);
                    }
                    OutputEvent::FillFinalized { fill } => {
                        add(&mut settled, &trades[&fill], 1);
                        finals += 1;
                    }
                    OutputEvent::FillRolledBack { fill, .. } => {
                        add(&mut live, &trades[&fill], -1);
                        reverts += 1;
                    }
                    _ => {}
                }
            }
            for (id, a) in &eng.state().accounts {
                let l = live.get(id).copied().unwrap_or_default();
                let s = settled.get(id).copied().unwrap_or_default();
                assert_eq!((a.position, a.quote), l, "live, account {id:?}");
                assert_eq!((a.settled_position, a.settled_quote), s, "settled");
            }
        }
        assert!(finals > 0 && reverts >= 3);
        assert!(eng.pending_fills().next().is_none());
    }

    #[test]
    fn one_commit_per_checkpoint_and_every_leaf_is_provable() {
        let (h, events) = sample_with_commits();
        let bytes = encode_input_log(&h, &events);
        let mut observed = Vec::new();
        let r = replay_with(&bytes, |s| {
            let (Some(c), eng) = (s.commit, s.engine) else {
                return;
            };
            let mut leaves = Vec::new();
            eng.for_each_leaf(|l| leaves.push(l));
            // One leaf per account, order, waiting order, pending fill,
            // revert count, seen entry and watermark, plus the engine leaf;
            // keys strictly increasing.
            let (st, seen) = (eng.state(), eng.seen());
            let parts = st.accounts.len() + st.book.len() + st.delayed.len();
            let fills = st.pending.len() + st.reverts.len() + st.ended.len();
            let replay_parts = seen.len() + seen.watermarks().count();
            assert_eq!(leaves.len(), 1 + parts + fills + replay_parts);
            assert_eq!(c.leaf_count, leaves.len() as u64);
            assert!(leaves.windows(2).all(|w| w[0].key() < w[1].key()));
            // The kept tree's root is the one rebuilt from every leaf.
            assert_eq!(full_root(eng), (c.root, c.leaf_count));
            let Leaf::Engine(e) = &leaves[0] else {
                panic!("first leaf {:?}", leaves[0])
            };
            assert_eq!(e.next_input_seq, c.input_seq + 1);
            assert_eq!(e.next_checkpoint, c.checkpoint + 1);
            for l in &leaves {
                let p = prove(eng, c.input_seq, l.key()).unwrap();
                assert_eq!(p.check(c), Some(Answer::Present(l)));
                assert_eq!(decode_proof(&encode_proof(&p).unwrap()).unwrap(), p);
                let later = Commit {
                    input_seq: c.input_seq + 1,
                    ..*c
                };
                assert_eq!(p.check(&later), None);
                let mut root = c.root;
                root[0] ^= 1;
                assert_eq!(p.check(&Commit { root, ..*c }), None);
            }
            let absent = LeafKey::Resting(crate::OrderId(u64::MAX));
            let p = prove(eng, c.input_seq, absent).unwrap();
            assert_eq!(p.check(c), Some(Answer::Absent));
            assert_eq!(decode_proof(&encode_proof(&p).unwrap()).unwrap(), p);
            // After another input, the tree is out of date: no proof.
            let mut next = eng.clone();
            let tick = InputEvent {
                ts: crate::Ts(eng.last_ts().0 + 1),
                body: crate::InputBody::Tick,
            };
            next.apply(&tick, &mut Vec::new());
            assert!(prove(&next, c.input_seq, LeafKey::Engine).is_none());
            // Not even for a key whose leaf did not change.
            assert!(prove(&next, c.input_seq, absent).is_none());
            observed.push(*c);
        })
        .unwrap();
        // One commit per checkpoint, numbered as the outputs say.
        let checkpoints: Vec<(u64, u64)> = r
            .output
            .iter()
            .filter_map(|o| match o.event {
                OutputEvent::Checkpointed { checkpoint } => Some((o.input_seq, checkpoint)),
                _ => None,
            })
            .collect();
        assert_eq!(checkpoints.len(), 4);
        let got: Vec<_> = r
            .commits
            .iter()
            .map(|c| (c.input_seq, c.checkpoint))
            .collect();
        assert_eq!(got, checkpoints);
        assert_eq!(r.commits, observed);
        assert_eq!(r.commits.last().unwrap().chain_head, r.chain_head);
        // A root signer signs every commit; the header's keys check them.
        let key = crate::test_keys::signer(1);
        let signed: Vec<_> = r
            .commits
            .iter()
            .map(|c| crate::commit::sign_commit(&key, h.header().domain, *c))
            .collect();
        let log = crate::codec::encode_commit_log(&signed);
        let back = crate::codec::decode_commit_log(&log).unwrap();
        assert_eq!(back, signed);
        assert!(back
            .iter()
            .all(|s| crate::commit::commit_signer(&h, s) == Some(1)));
    }

    #[test]
    fn the_chain_covers_the_header_and_every_record_in_both_logs() {
        let (h, events) = sample_with_commits();
        let bytes = encode_input_log(&h, &events);
        let base = replay(&bytes).unwrap();
        // Recomputed independently: each input record's bytes, with the
        // output records that carry its sequence number.
        let (_, mut records) = decode_input_log(&bytes).unwrap();
        let mut head = genesis(records.header_bytes());
        let mut seq = 0;
        while let Some((Ok(_), rec_bytes)) = records.next_with_bytes() {
            let mut out = Vec::new();
            for r in base.output.iter().filter(|r| r.input_seq == seq) {
                encode_output_record(&mut out, r);
            }
            head = link(&head, rec_bytes, &out);
            seq += 1;
        }
        assert_eq!(seq, events.len() as u64);
        assert_eq!(head, base.chain_head);

        // A different header byte (max_qty, which changes no output):
        // every commit's chain head changes, and nothing else.
        let mut h2 = bytes.clone();
        h2[13] ^= 1;
        let other = replay(&h2).unwrap();
        assert_eq!(other.output, base.output);
        for (a, b) in other.commits.iter().zip(&base.commits) {
            assert_ne!(a.chain_head, b.chain_head);
            assert_eq!((a.root, a.leaf_count), (b.root, b.leaf_count));
        }
        // The last input (the final checkpoint) one nanosecond later: the
        // commits before it stay, its own commit and the head change.
        let mut later = events.clone();
        let last = later.len() - 1;
        later[last].ts = Ts(later[last].ts.0 + 1);
        let other = replay(&encode_input_log(&h, &later)).unwrap();
        let n = base.commits.len();
        assert_eq!(other.commits[..n - 1], base.commits[..n - 1]);
        assert_ne!(other.commits[n - 1], base.commits[n - 1]);
        assert_ne!(other.chain_head, base.chain_head);
        // A malformed tail is not linked: the head is the one before it.
        let mut tail = bytes.clone();
        tail.push(99);
        let cut = replay(&tail).unwrap();
        assert_eq!(cut.chain_head, base.chain_head);
        assert!(matches!(
            cut.output.last().unwrap().event,
            OutputEvent::InputMalformed { .. }
        ));
    }
}
