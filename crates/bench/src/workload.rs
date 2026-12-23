//! Seeded synthetic workloads. The order mix is a guess, not a model of
//! tPlus or of any venue.

use std::collections::VecDeque;

use ed25519_dalek::SigningKey;
use vme_engine::auth::{sign_cancel, sign_order};
use vme_engine::{
    test_keys, AccountId, CancelOrder, Config, Domain, Engine, Fault, InputBody, InputEvent,
    NewOrder, OrderKind, Price, Qty, SelfTradePolicy, Side, Signer, Ts, ValidHeader,
};

/// The signing domain of every bench log.
pub const DOMAIN: Domain = Domain {
    deployment_id: 0xbe_4c,
    market_id: 1,
};

/// The seed `vme-bench run` uses.
pub const SEED: u64 = 20_261_220;

/// Accounts 1..=MAKERS quote; the rest take.
const MAKERS: u64 = 8;
/// Accounts in the market workload.
const ACCOUNTS: u64 = 32;
/// Time between inputs: 5 ms, so about 60 000 inputs per 5-minute window.
const STEP_NS: u64 = 5_000_000;
/// Inputs between checkpoints.
const CHECKPOINT_EVERY: u64 = 200;
/// Every this many fill decisions, roll back instead of finalizing.
const ROLLBACK_EVERY: u64 = 25;
/// Past this many pending fills, every free slot decides one.
const PENDING_LAG: usize = 16;
/// An order's lifetime: 1 hour.
const EXPIRY_NS: u64 = 3_600_000_000_000;
/// Where the mid price starts, in ticks.
const MID: u64 = 100_000;

/// SplitMix64: a small, non-cryptographic generator that chooses events.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// A generator from a seed.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z.wrapping_shr(30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z.wrapping_shr(27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z.wrapping_shr(31)
    }

    /// A number in `0..n` (`0` if `n` is 0). Slightly biased; fine for
    /// choosing events.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64().checked_rem(n).unwrap_or(0)
    }

    /// A number in `lo..=hi`.
    pub fn between(&mut self, lo: u64, hi: u64) -> u64 {
        lo.saturating_add(self.below(hi.saturating_sub(lo).saturating_add(1)))
    }

    fn side(&mut self) -> Side {
        if self.below(2) == 0 {
            Side::Buy
        } else {
            Side::Sell
        }
    }
}

/// A header and the events of one synthetic log.
#[derive(Clone, Debug)]
pub struct Workload {
    /// The checked header.
    pub header: ValidHeader,
    /// Every input, in order.
    pub events: Vec<InputEvent>,
}

/// Signs orders and cancels for the workload's accounts, each with its
/// own client order id counter.
struct Signers {
    keys: Vec<SigningKey>,
    next_id: Vec<u64>,
}

impl Signers {
    fn new(accounts: u64) -> Self {
        Signers {
            keys: (1..=accounts).map(test_keys::account).collect(),
            next_id: (1..=accounts).map(|_| 1).collect(),
        }
    }

    fn id(&mut self, account: u64) -> u64 {
        let slot = usize::try_from(account.saturating_sub(1)).ok();
        match slot.and_then(|i| self.next_id.get_mut(i)) {
            Some(n) => {
                let id = *n;
                *n = n.saturating_add(1);
                id
            }
            None => 0,
        }
    }

    fn key(&self, account: u64) -> Option<&SigningKey> {
        self.keys
            .get(usize::try_from(account.saturating_sub(1)).ok()?)
    }

    #[allow(clippy::too_many_arguments)]
    fn order(
        &mut self,
        ts: u64,
        account: u64,
        side: Side,
        kind: OrderKind,
        price: u64,
        qty: u64,
    ) -> Option<(InputEvent, u64)> {
        let id = self.id(account);
        let o = NewOrder {
            account: AccountId(account),
            signer: Signer::Account,
            side,
            kind,
            price: Price(price),
            qty: Qty(qty),
            creation_ts: Ts(ts),
            client_order_id: id,
            expiry_ts: Ts(ts.saturating_add(EXPIRY_NS)),
        };
        let sig = sign_order(self.key(account)?, DOMAIN, &o);
        let ev = InputEvent {
            ts: Ts(ts),
            body: InputBody::NewOrder(o, sig),
        };
        Some((ev, id))
    }

    fn cancel(&mut self, ts: u64, account: u64, target: u64) -> Option<InputEvent> {
        let c = CancelOrder {
            account: AccountId(account),
            target_client_order_id: target,
            creation_ts: Ts(ts),
            client_order_id: self.id(account),
        };
        let sig = sign_cancel(self.key(account)?, DOMAIN, &c);
        Some(InputEvent {
            ts: Ts(ts),
            body: InputBody::Cancel(c, sig),
        })
    }
}

fn header(config: Config, accounts: u64) -> Result<ValidHeader, String> {
    let ids: Vec<u64> = (1..=accounts).collect();
    test_keys::header(config, DOMAIN, &ids)
        .validate()
        .map_err(|e| format!("bench header refused: {e:?}"))
}

/// The market workload: `inputs` inputs from `seed`.
pub fn market(seed: u64, inputs: u64) -> Result<Workload, String> {
    let config = Config {
        max_price: Price(1_000_000),
        max_qty: Qty(1_000_000),
        speed_bump_ns: 0,
        self_trade: SelfTradePolicy::CancelMaker,
        max_open_orders: 65_536,
        max_pending_fills: 65_536,
        max_reverts: 3,
        max_open_orders_per_account: 8_192,
        max_recent_orders_per_key: 10_000,
    };
    let header = header(config, ACCOUNTS)?;
    let mut rng = Rng::new(seed);
    let mut s = Signers::new(ACCOUNTS);
    let missing = || "bench: missing key".to_owned();
    // Apply the log as it is written, so makers cancel orders still live.
    let mut eng = Engine::new(&header);
    let mut out = Vec::new();
    // Each maker's orders, oldest first; dead ones are dropped when met.
    let mut quotes: Vec<VecDeque<u64>> = (0..MAKERS).map(|_| VecDeque::new()).collect();
    let mut mid = MID;
    let (mut since_close, mut decisions) = (0u64, 0u64);
    let mut events = Vec::new();
    let mut ts = 0u64;
    let mut i = 0u64;
    while i < inputs {
        i = i.saturating_add(1);
        ts = ts.saturating_add(STEP_NS);
        if rng.below(10) == 0 {
            mid = if rng.below(2) == 0 {
                mid.saturating_add(1)
            } else {
                mid.saturating_sub(1)
            };
        }
        // The oldest pending fill, decided in one free slot in four, or in
        // every one once too many are pending.
        let decide = eng
            .pending_fills()
            .next()
            .filter(|_| eng.state().pending.len() > PENDING_LAG || rng.below(4) == 0);
        let body = if since_close >= CHECKPOINT_EVERY {
            since_close = 0;
            InputBody::Checkpoint
        } else if let Some(fill) = decide {
            decisions = decisions.saturating_add(1);
            let rollbacks = decisions.checked_div(ROLLBACK_EVERY).unwrap_or(0);
            if decisions.checked_rem(ROLLBACK_EVERY) != Some(0) {
                InputBody::Finalize { fill }
            } else if rollbacks.checked_rem(2) == Some(0) {
                InputBody::Rollback {
                    fill,
                    at_fault: Fault::Maker,
                }
            } else {
                InputBody::Rollback {
                    fill,
                    at_fault: Fault::Taker,
                }
            }
        } else {
            since_close = since_close.saturating_add(1);
            let roll = rng.below(100);
            let maker = rng.between(1, MAKERS);
            let book = quotes
                .get_mut(usize::try_from(maker.saturating_sub(1)).unwrap_or(0))
                .ok_or_else(missing)?;
            if (45..70).contains(&roll) {
                // The oldest live order; with none, the maker quotes.
                let mut target = None;
                while let Some(id) = book.pop_front() {
                    if eng.state().live_order(AccountId(maker), id).is_some() {
                        target = Some(id);
                        break;
                    }
                }
                if let Some(target) = target {
                    let ev = s.cancel(ts, maker, target).ok_or_else(missing)?;
                    out.clear();
                    eng.apply(&ev, &mut out);
                    events.push(ev);
                    continue;
                }
            }
            let ev = if roll < 70 {
                let side = rng.side();
                let off = rng.between(1, 10);
                let price = match side {
                    Side::Buy => mid.saturating_sub(off),
                    Side::Sell => mid.saturating_add(off),
                };
                let kind = if rng.below(4) == 0 {
                    OrderKind::PostOnly
                } else {
                    OrderKind::Limit
                };
                let qty = rng.between(1, 10);
                let (ev, id) = s
                    .order(ts, maker, side, kind, price, qty)
                    .ok_or_else(missing)?;
                book.push_back(id);
                ev
            } else {
                let taker = rng.between(MAKERS.saturating_add(1), ACCOUNTS);
                let side = rng.side();
                let (kind, reach, qty) = if roll < 90 {
                    (OrderKind::Ioc, rng.between(0, 5), rng.between(1, 20))
                } else {
                    (OrderKind::Limit, rng.between(0, 2), rng.between(1, 5))
                };
                let price = match side {
                    Side::Buy => mid.saturating_add(reach),
                    Side::Sell => mid.saturating_sub(reach),
                };
                s.order(ts, taker, side, kind, price, qty)
                    .ok_or_else(missing)?
                    .0
            };
            out.clear();
            eng.apply(&ev, &mut out);
            events.push(ev);
            continue;
        };
        let ev = InputEvent { ts: Ts(ts), body };
        out.clear();
        eng.apply(&ev, &mut out);
        events.push(ev);
    }
    Ok(Workload { header, events })
}

/// `resting` non-crossing limit orders from 64 accounts, then `extra`
/// more, all within one replay window; caps allow them all.
pub fn deep_book(seed: u64, resting: u64, extra: u64) -> Result<Workload, String> {
    const DEEP_ACCOUNTS: u64 = 64;
    let total = resting.saturating_add(extra);
    let per_account = total
        .checked_div(DEEP_ACCOUNTS)
        .unwrap_or(0)
        .saturating_add(1);
    let config = Config {
        max_price: Price(1_000_000),
        max_qty: Qty(1_000_000),
        speed_bump_ns: 0,
        self_trade: SelfTradePolicy::CancelMaker,
        max_open_orders: 65_536,
        max_pending_fills: 65_536,
        max_reverts: 3,
        max_open_orders_per_account: per_account.min(65_536),
        max_recent_orders_per_key: per_account.saturating_add(16),
    };
    let header = header(config, DEEP_ACCOUNTS)?;
    let mut rng = Rng::new(seed);
    let mut s = Signers::new(DEEP_ACCOUNTS);
    let mut events = Vec::new();
    // 1 ms apart: 60 000 orders take a minute, inside the window.
    let mut ts = 0u64;
    for n in 0..total {
        ts = ts.saturating_add(1_000_000);
        let account = n.checked_rem(DEEP_ACCOUNTS).unwrap_or(0).saturating_add(1);
        let side = rng.side();
        let off = rng.between(1, 5_000);
        let price = match side {
            Side::Buy => MID.saturating_sub(off),
            Side::Sell => MID.saturating_add(off),
        };
        let qty = rng.between(1, 10);
        let (ev, _) = s
            .order(ts, account, side, OrderKind::Limit, price, qty)
            .ok_or_else(|| "bench: missing key".to_owned())?;
        events.push(ev);
    }
    Ok(Workload { header, events })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::measure::{apply_latency, commit_cost, signature_latency, throughput};
    use std::collections::BTreeSet;
    use vme_engine::codec::encode_input_log;
    use vme_engine::{replay, OutputEvent};

    #[test]
    fn the_same_seed_writes_the_same_log() {
        let a = market(7, 500).unwrap();
        let b = market(7, 500).unwrap();
        let c = market(8, 500).unwrap();
        let bytes = |w: &Workload| encode_input_log(&w.header, &w.events);
        assert_eq!(bytes(&a), bytes(&b));
        assert_ne!(bytes(&a), bytes(&c));
        assert_eq!(a.events.len(), 500);
    }

    /// The log replays cleanly, has every input kind, trades, rests and a
    /// rollback, and passes the verifier.
    #[test]
    fn the_market_log_is_honest_and_varied() {
        let w = market(SEED, 12_000).unwrap();
        let r = replay(&encode_input_log(&w.header, &w.events)).unwrap();
        assert!(!r
            .output
            .iter()
            .any(|o| matches!(o.event, OutputEvent::InputMalformed { .. })));
        let samples = apply_latency(&w);
        let kinds: BTreeSet<&str> = samples.keys().map(String::as_str).collect();
        for k in [
            "new order: trades at 1 price",
            "new order: trades at 2+ prices",
            "new order: rests",
            "new order: cancelled unfilled",
            "new order: self-trade cancel",
            "new order: refused (PostOnlyWouldCross)",
            "cancel",
            "checkpoint",
            "finalize",
            "rollback",
        ] {
            assert!(kinds.contains(k), "{k} missing from {kinds:?}");
        }
        // Refused cancels are rare.
        let count = |pred: &dyn Fn(&str) -> bool| -> usize {
            samples
                .iter()
                .filter(|(k, _)| pred(k))
                .map(|(_, v)| v.len())
                .sum()
        };
        let cancels = count(&|k| k.starts_with("cancel"));
        let refused = count(&|k| k.starts_with("cancel: refused"));
        assert!(cancels > 1_000, "{cancels} cancels");
        assert!(
            refused * 20 < cancels,
            "{refused} of {cancels} cancels refused"
        );
        // No order is refused for the quota: the mix stays within it.
        assert!(!r.output.iter().any(|o| matches!(
            o.event,
            OutputEvent::Rejected {
                reason: vme_engine::RejectReason::TooManyRecentOrders
            }
        )));
        // Every fill is decided in time: none goes stale.
        assert!(!r.output.iter().any(|o| matches!(
            o.event,
            OutputEvent::FillRolledBack {
                reason: vme_engine::RevertReason::Stale,
                ..
            }
        )));
        let t = throughput(&w, 1).unwrap();
        assert_eq!(t.inputs, 12_000);
    }

    /// Every signature in the log is checked; a failure is counted.
    #[test]
    fn a_bad_signature_is_counted() {
        let mut w = market(SEED, 300).unwrap();
        let good = signature_latency(&w);
        assert_eq!(good.failed, 0);
        assert!(!good.samples.is_empty());
        let sig = w
            .events
            .iter_mut()
            .find_map(|e| match &mut e.body {
                vme_engine::InputBody::NewOrder(_, s) => Some(s),
                _ => None,
            })
            .unwrap();
        sig.0[0] ^= 1;
        let bad = signature_latency(&w);
        assert_eq!(bad.failed, 1);
        assert_eq!(bad.samples.len() + 1, good.samples.len());
    }

    #[test]
    fn a_deep_book_rests_every_order() {
        let b = commit_cost(500, 2).unwrap();
        assert_eq!(b.resting, 500);
        assert_eq!(b.seen, 500);
        // One leaf per order and seen entry, plus accounts and the engine.
        assert!(b.leaves > 1_000);
        assert_eq!(b.checkpoint.len(), 2);
        assert_eq!(b.commit_root.len(), 2);
        assert_eq!(b.full_root.len(), 2);
    }
}
