//! The checks behind each fuzz target.

use vme_engine::auth::{sign_cancel, sign_order, MAX_EXPIRY_NS, WINDOW_FUTURE_NS, WINDOW_PAST_NS};
use vme_engine::codec::{
    decode_commit_log, decode_input_log, decode_output_log, decode_proof, decode_quotes,
    encode_commit_log, encode_input_log, encode_output_log, encode_proof, encode_quotes,
};
use vme_engine::commit::{engine_root, full_root};
use vme_engine::leaf::Leaf;
use vme_engine::{
    replay, test_keys, AccountId, CancelOrder, Config, Domain, Engine, Fault, FillId, InputBody,
    InputEvent, NewOrder, OrderKind, OutputEvent, Price, Qty, SelfTradePolicy, Side, Signer, Ts,
};
use vme_verifier::audit::Auditor;
use vme_verifier::verify::{verify, Failure, Options};

const DOMAIN: Domain = Domain {
    deployment_id: 1,
    market_id: 1,
};

/// Most inputs one `ops` run applies.
const MAX_OPS: usize = 512;

/// Every decoder: no panic, and whatever decodes re-encodes to the same
/// bytes.
pub fn decode(data: &[u8]) {
    if let Ok((header, records)) = decode_input_log(data) {
        if let Ok(events) = records.collect::<Result<Vec<_>, _>>() {
            assert_eq!(encode_input_log(&header, &events), data);
        }
    }
    if let Ok(r) = decode_output_log(data) {
        assert_eq!(encode_output_log(&r), data);
    }
    if let Ok(c) = decode_commit_log(data) {
        assert_eq!(encode_commit_log(&c), data);
    }
    if let Ok(p) = decode_proof(data) {
        assert_eq!(encode_proof(&p).as_deref(), Some(data));
        // Checking any proof against any root ends without a panic.
        let root = p.proof.siblings.last().copied().unwrap_or_default();
        let _ = p.proof.check(&root);
    }
    if let Ok(q) = decode_quotes(data) {
        assert_eq!(encode_quotes(&q).as_deref(), Some(data));
    }
    if let Some(l) = Leaf::from_bytes(data) {
        assert_eq!(l.to_bytes(), data);
    }
}

/// Verifies arbitrary bytes as an input log, with no commit logs: no panic,
/// and the auditor never disagrees with the engine. Returns the inputs read.
pub fn replay_bytes(data: &[u8]) -> u64 {
    let Ok(report) = verify(data, &[], Options::default()) else {
        return 0;
    };
    for f in &report.failures {
        assert!(!matches!(f, Failure::Audit(_)), "{f:?}");
    }
    report.inputs
}

/// Reads bytes one at a time; 0 once they run out.
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn next(&mut self) -> u8 {
        let (b, rest) = self.0.split_first().map_or((0, &[][..]), |(b, r)| (*b, r));
        self.0 = rest;
        b
    }

    /// The next byte, reduced to `0..n`.
    fn pick(&mut self, n: u8) -> u8 {
        self.next().checked_rem(n).unwrap_or(0)
    }

    fn pick64(&mut self, n: u8) -> u64 {
        u64::from(self.pick(n))
    }
}

/// An edge case applied to the next input, about one input in 16.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Odd {
    None,
    TimeBack,
    CreatedPast,
    CreatedFuture,
    ExpiryAtCreation,
    ExpiryNow,
    ExpiryMax,
    PriceEdge,
    QtyEdge,
    UnknownAccount,
    LiquidatorAnyKind,
    BadCancelSignature,
}

fn odd(b: &mut Bytes<'_>) -> Odd {
    if b.pick(16) != 0 {
        return Odd::None;
    }
    match b.pick(11) {
        0 => Odd::TimeBack,
        1 => Odd::CreatedPast,
        2 => Odd::CreatedFuture,
        3 => Odd::ExpiryAtCreation,
        4 => Odd::ExpiryNow,
        5 => Odd::ExpiryMax,
        6 => Odd::PriceEdge,
        7 => Odd::QtyEdge,
        8 => Odd::UnknownAccount,
        9 => Odd::LiquidatorAnyKind,
        _ => Odd::BadCancelSignature,
    }
}

/// `max`, one below or one above it, or 0.
fn edge(b: &mut Bytes<'_>, max: u64) -> u64 {
    match b.pick(4) {
        0 => max,
        1 => max.saturating_sub(1),
        2 => max.saturating_add(1),
        _ => 0,
    }
}

/// What an `ops` run produced: each output event kind, and each reject
/// reason, by name.
pub type Reach = std::collections::BTreeSet<String>;

/// Bytes read as a config and a stream of mostly validly signed inputs,
/// with edge cases. The auditor checks every input, and replaying and
/// verifying the whole stream as a log must agree.
pub fn ops(data: &[u8]) -> Reach {
    let mut b = Bytes(data);
    let max_open = b.pick64(16).saturating_add(1);
    let config = Config {
        max_price: Price(if b.pick(8) == 0 { u64::MAX } else { 1_000 }),
        max_qty: Qty(if b.pick(8) == 0 { u64::MAX } else { 20 }),
        speed_bump_ns: b.pick64(4).saturating_mul(1_000),
        self_trade: match b.pick(4) {
            0 => SelfTradePolicy::Allow,
            1 => SelfTradePolicy::CancelTaker,
            2 => SelfTradePolicy::CancelMaker,
            _ => SelfTradePolicy::CancelBoth,
        },
        max_open_orders: max_open,
        max_pending_fills: b.pick64(8).saturating_add(1),
        max_reverts: b.pick64(3).saturating_add(1),
        max_open_orders_per_account: b.pick64(8).saturating_add(1).min(max_open),
        max_recent_orders_per_key: b.pick64(16).saturating_add(1),
    };
    let Ok(header) = test_keys::header(config, DOMAIN, &[1, 2, 3, 4]).validate() else {
        return Reach::new();
    };
    let mut eng = Engine::new(&header);
    let mut auditor = Auditor::new(header.header());
    let (mut out, mut all, mut events) = (Vec::new(), Vec::new(), Vec::new());
    let mut fills_made = 0u64;
    let mut ts = if b.pick(16) == 0 {
        u64::MAX - 10_000_000_000
    } else {
        1_000_000_000_000
    };
    let quarter = MAX_EXPIRY_NS.checked_div(4).unwrap_or(0);
    for seq in 0..MAX_OPS {
        if b.0.is_empty() {
            break;
        }
        ts = ts.saturating_add(match b.pick(6) {
            0 => 0,
            1 => 1,
            2 => 1_000,
            3 => 3_000,
            4 => 1_000_000,
            _ => 300_000_000_000,
        });
        let odd = odd(&mut b);
        let at = if odd == Odd::TimeBack {
            ts.saturating_sub(b.pick64(3).saturating_add(1))
        } else {
            ts
        };
        let account = if odd == Odd::UnknownAccount {
            AccountId(5)
        } else {
            AccountId(b.pick64(4).saturating_add(1))
        };
        let created = match odd {
            Odd::CreatedPast => at
                .saturating_sub(WINDOW_PAST_NS)
                .saturating_sub(b.pick64(2)),
            Odd::CreatedFuture => at
                .saturating_add(WINDOW_FUTURE_NS)
                .saturating_add(b.pick64(2)),
            _ => at.saturating_sub(b.pick64(3).saturating_mul(1_000)),
        };
        let body = match b.pick(8) {
            0..=3 => {
                let kind = match b.pick(4) {
                    0 => OrderKind::Limit,
                    1 => OrderKind::Ioc,
                    2 => OrderKind::PostOnly,
                    _ => OrderKind::ReduceOnlyIoc,
                };
                let liquidator = (kind == OrderKind::ReduceOnlyIoc
                    || odd == Odd::LiquidatorAnyKind)
                    && b.pick(2) == 0;
                let expiry = match odd {
                    Odd::ExpiryAtCreation => created,
                    Odd::ExpiryNow => at,
                    Odd::ExpiryMax => created
                        .saturating_add(MAX_EXPIRY_NS)
                        .saturating_add(b.pick64(2)),
                    _ => created
                        .saturating_add(quarter.saturating_mul(b.pick64(4)))
                        .saturating_add(1_000_000_000),
                };
                let price = if odd == Odd::PriceEdge {
                    edge(&mut b, config.max_price.0)
                } else {
                    b.pick64(11).saturating_add(95)
                };
                let qty = if odd == Odd::QtyEdge {
                    edge(&mut b, config.max_qty.0)
                } else {
                    b.pick64(10).saturating_add(1)
                };
                let o = NewOrder {
                    account,
                    signer: if liquidator {
                        Signer::Liquidator
                    } else {
                        Signer::Account
                    },
                    side: if b.pick(2) == 0 {
                        Side::Buy
                    } else {
                        Side::Sell
                    },
                    kind,
                    price: Price(price),
                    qty: Qty(qty),
                    creation_ts: Ts(created),
                    client_order_id: b.pick64(8),
                    expiry_ts: Ts(expiry),
                };
                let key = if liquidator {
                    test_keys::liquidator()
                } else {
                    test_keys::account(account.0)
                };
                let mut sig = sign_order(&key, DOMAIN, &o);
                if let (0, Some(x)) = (b.pick(16), sig.0.first_mut()) {
                    *x ^= 1;
                }
                InputBody::NewOrder(o, sig)
            }
            4 => {
                let c = CancelOrder {
                    account,
                    target_client_order_id: b.pick64(8),
                    creation_ts: Ts(created),
                    client_order_id: b.pick64(8),
                };
                let mut sig = sign_cancel(&test_keys::account(account.0), DOMAIN, &c);
                if let (Odd::BadCancelSignature, Some(x)) = (odd, sig.0.first_mut()) {
                    *x ^= 1;
                }
                InputBody::Cancel(c, sig)
            }
            5 => InputBody::Tick,
            6 => InputBody::Checkpoint,
            _ => {
                let k = usize::from(b.next());
                let picked = k
                    .checked_rem(eng.state().pending.len())
                    .and_then(|i| eng.pending_fills().nth(i));
                let fill = match (b.pick(8), picked) {
                    (2.., Some(p)) => p,
                    // Around the next fill id: just made, not yet made.
                    (1, _) => FillId(fills_made.saturating_add(b.pick64(4)).saturating_sub(2)),
                    _ => FillId(b.pick64(8)),
                };
                match b.pick(3) {
                    0 => InputBody::Finalize { fill },
                    1 => InputBody::Rollback {
                        fill,
                        at_fault: Fault::Maker,
                    },
                    _ => InputBody::Rollback {
                        fill,
                        at_fault: Fault::Taker,
                    },
                }
            }
        };
        let ev = InputEvent { ts: Ts(at), body };
        out.clear();
        eng.apply(&ev, &mut out);
        let seq = u64::try_from(seq).unwrap_or(u64::MAX);
        let checked = auditor
            .observe(seq, &ev, &out)
            .and_then(|()| auditor.compare(seq, &eng));
        assert_eq!(checked, Ok(()));
        // The kept tree, brought up to date after every input, matches a
        // tree rebuilt from every leaf.
        assert_eq!(engine_root(&mut eng), full_root(&eng));
        let trades = out
            .iter()
            .filter(|r| matches!(r.event, OutputEvent::Trade(_)))
            .count();
        fills_made = fills_made.saturating_add(u64::try_from(trades).unwrap_or(u64::MAX));
        all.extend_from_slice(&out);
        events.push(ev);
    }
    let bytes = encode_input_log(&header, &events);
    let replayed = replay(&bytes).map(|r| r.output);
    assert_eq!(replayed.as_ref(), Ok(&all));
    assert_eq!(
        replay_bytes(&bytes),
        u64::try_from(events.len()).unwrap_or(u64::MAX)
    );
    all.iter()
        .flat_map(|r| {
            let name = match r.event {
                OutputEvent::Rejected { reason } => format!("{reason:?}"),
                e => format!("{e:?}")
                    .split([' ', '('])
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
            };
            let why = match r.event {
                OutputEvent::Cancelled { reason, .. } => Some(format!("{reason:?}")),
                OutputEvent::FillRolledBack { reason, .. } => Some(format!("{reason:?}")),
                _ => None,
            };
            std::iter::once(name).chain(why)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `n` bytes from SplitMix64 with seed `seed`.
    fn scrambled(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = x;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                (z ^ (z >> 31)).to_le_bytes()[0]
            })
            .collect()
    }

    /// Each check runs clean on fixed byte patterns, from empty to long.
    #[test]
    fn checks_pass_on_fixed_inputs() {
        let mut inputs: Vec<Vec<u8>> = vec![Vec::new(), vec![0], vec![255; 64]];
        inputs.push((0..=255).collect());
        inputs.push(scrambled(1, 4_000));
        for data in &inputs {
            decode(data);
            replay_bytes(data);
            ops(data);
        }
    }

    /// A few streams reach matching, fills settling and rolling back,
    /// and every edge-case refusal.
    #[test]
    fn ops_reaches_matching_fills_and_edge_cases() {
        let mut reach = Reach::new();
        for seed in 0..8 {
            reach.extend(ops(&scrambled(seed, 6_000)));
        }
        for want in [
            "Trade",
            "Rested",
            "Delayed",
            "Checkpointed",
            "FillFinalized",
            "FillRolledBack",
            "Rematched",
            "TimestampDecreased",
            "OutsideWindow",
            "BadExpiry",
            "Expired",
            "PriceOutOfRange",
            "QtyOutOfRange",
            "UnknownAccount",
            "LiquidatorNotReduceOnly",
            "BadSignature",
            "Stale",
            "MakerAtFault",
            "TakerAtFault",
            "TooManyReverts",
            "TakerEnded",
            "PendingFillsFull",
            "FillNotPending",
        ] {
            assert!(reach.contains(want), "{want} not reached: {reach:?}");
        }
    }

    /// A real log gets past the header: `replay_bytes` reads its inputs.
    #[test]
    fn replay_bytes_reads_a_real_log() {
        let config = Config {
            max_price: Price(1_000),
            max_qty: Qty(20),
            speed_bump_ns: 0,
            self_trade: SelfTradePolicy::CancelMaker,
            max_open_orders: 10,
            max_pending_fills: 4,
            max_reverts: 3,
            max_open_orders_per_account: 10,
            max_recent_orders_per_key: 10,
        };
        let header = test_keys::header(config, DOMAIN, &[1]).validate().unwrap();
        let events = [InputEvent {
            ts: Ts(5),
            body: InputBody::Checkpoint,
        }; 3];
        assert_eq!(replay_bytes(&encode_input_log(&header, &events)), 3);
    }
}
