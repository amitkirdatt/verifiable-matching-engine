//! Independent auditor: rebuilds the market from output events alone,
//! predicts each input's outcome, and checks the engine's output and state.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ed25519_dalek::{Signature, VerifyingKey};
use vme_engine::{
    AccountId, CancelOrder, CancelReason, Config, Domain, Engine, Fault, FillId, Header, InputBody,
    InputEvent, NewOrder, OrderId, OrderKind, OutputEvent, OutputRecord, Qty, RejectReason,
    RevertReason, SelfTradePolicy, Side, Sig, Signer, Stream, Trade,
};

/// A rule the engine's output broke: the input it was found at, and what
/// was wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// Sequence number of the input whose outputs broke the rule.
    pub input_seq: u64,
    /// What was wrong.
    pub message: String,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "input {}: {}", self.input_seq, self.message)
    }
}

/// Internal result: the message of the first broken rule.
type R<T = ()> = Result<T, String>;

// These macros `return` from the enclosing function: do not use them in a
// closure.

/// Fails the check with a message unless `cond` holds.
macro_rules! ensure {
    ($cond:expr) => {
        if !$cond {
            return Err(format!("check failed: {}", stringify!($cond)));
        }
    };
    ($cond:expr, $($msg:tt)+) => {
        if !$cond {
            return Err(format!($($msg)+));
        }
    };
}

/// Fails the check unless the two values are equal; the message shows both.
macro_rules! ensure_eq {
    ($a:expr, $b:expr $(,)?) => {
        ensure_eq!($a, $b, "{} == {}", stringify!($a), stringify!($b))
    };
    ($a:expr, $b:expr, $($msg:tt)+) => {
        match (&$a, &$b) {
            (a, b) => {
                if a != b {
                    return Err(format!("{}: {:?} vs {:?}", format_args!($($msg)+), a, b));
                }
            }
        }
    };
}

/// Fails the check if the two values are equal.
macro_rules! ensure_ne {
    ($a:expr, $b:expr $(,)?) => {
        ensure_ne!($a, $b, "{} != {}", stringify!($a), stringify!($b))
    };
    ($a:expr, $b:expr, $($msg:tt)+) => {
        match (&$a, &$b) {
            (a, b) => {
                if a == b {
                    return Err(format!("{}: both {:?}", format!($($msg)+), a));
                }
            }
        }
    };
}

/// Fails the check with a message.
macro_rules! fail {
    ($($msg:tt)+) => {
        return Err(format!($($msg)+))
    };
}

/// A missing value is a broken rule, not a panic.
trait Need<T> {
    fn need(self, what: &str) -> R<T>;
}

impl<T> Need<T> for Option<T> {
    fn need(self, what: &str) -> R<T> {
        self.ok_or_else(|| what.to_string())
    }
}

impl<T, E> Need<T> for Result<T, E> {
    fn need(self, what: &str) -> R<T> {
        self.map_err(|_| what.to_string())
    }
}

/// Adds one to a coverage counter.
fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// A collection length as `u64` (lengths never reach 2^64).
fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The sum of `parts`, or `None` on overflow.
fn sum(parts: &[u64]) -> Option<u64> {
    parts.iter().try_fold(0u64, |acc, x| acc.checked_add(*x))
}

/// The replay window and lifetime limits, set independently of the engine.
const PAST_NS: u64 = 300_000_000_000;
const FUTURE_NS: u64 = 5_000_000_000;
const LIFETIME_NS: u64 = 2_592_000_000_000_000;
/// A fill pending longer than this is reverted (tPlus docs).
const STALE_NS: u64 = 300_000_000_000;

/// The signed bytes of an order, encoded independently of the engine.
fn order_bytes(d: Domain, o: &NewOrder) -> Vec<u8> {
    let mut m = b"VME/v1/order\0".to_vec();
    for v in [d.deployment_id, d.market_id, o.account.0] {
        m.extend(v.to_le_bytes());
    }
    // The codes, set independently of the engine.
    let signer = match o.signer {
        Signer::Account => 0u8,
        Signer::Liquidator => 1,
    };
    let side = match o.side {
        Side::Buy => 0u8,
        Side::Sell => 1,
    };
    let kind = match o.kind {
        OrderKind::Limit => 0u8,
        OrderKind::Ioc => 1,
        OrderKind::ReduceOnlyIoc => 2,
        OrderKind::PostOnly => 3,
    };
    m.extend([signer, side, kind]);
    for v in [
        o.price.0,
        o.qty.0,
        o.creation_ts.0,
        o.client_order_id,
        o.expiry_ts.0,
    ] {
        m.extend(v.to_le_bytes());
    }
    m
}

/// The signed bytes of a cancel.
fn cancel_bytes(d: Domain, c: &CancelOrder) -> Vec<u8> {
    let mut m = b"VME/v1/cancel\0".to_vec();
    for v in [
        d.deployment_id,
        d.market_id,
        c.account.0,
        c.target_client_order_id,
        c.creation_ts.0,
        c.client_order_id,
    ] {
        m.extend(v.to_le_bytes());
    }
    m
}

/// A strict Ed25519 check; a key that did not decode verifies nothing.
fn verifies(key: Option<&VerifyingKey>, msg: &[u8], sig: &Sig) -> bool {
    key.is_some_and(|k| k.verify_strict(msg, &Signature::from_bytes(&sig.0)).is_ok())
}

/// Does a signed input's signature verify under the key its signer names?
/// `None` for an unsigned input.
fn signature_ok(
    keys: &BTreeMap<AccountId, VerifyingKey>,
    liquidator: Option<&VerifyingKey>,
    d: Domain,
    ev: &InputEvent,
) -> Option<bool> {
    match ev.body {
        InputBody::NewOrder(o, sig) => {
            let key = match o.signer {
                Signer::Account => keys.get(&o.account),
                Signer::Liquidator => liquidator,
            };
            Some(verifies(key, &order_bytes(d, &o), &sig))
        }
        InputBody::Cancel(c, sig) => {
            Some(verifies(keys.get(&c.account), &cancel_bytes(d, &c), &sig))
        }
        _ => None,
    }
}

fn in_window(creation: u64, now: u64) -> bool {
    creation >= now.saturating_sub(PAST_NS) && creation <= now.saturating_add(FUTURE_NS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Resting {
    account: AccountId,
    side: Side,
    price: u64,
    remaining: u64,
    priority: u64,
    expiry: u64,
    coid: u64,
}

/// Per-order accounting: original = filled + cancelled + lost + resting +
/// delayed.
#[derive(Clone, Copy, Debug, Default)]
struct Ledger {
    orig: u64,
    /// Lots in fills not rolled back.
    filled: u64,
    cancelled: u64,
    /// Lots of rolled-back fills that did not come back to the order.
    lost: u64,
}

impl Ledger {
    /// Lots still open. Saturating: an overfill is a violation checked
    /// separately every time a part grows.
    fn open(&self) -> u64 {
        self.orig
            .saturating_sub(self.filled)
            .saturating_sub(self.cancelled)
            .saturating_sub(self.lost)
    }

    /// The parts add up to at most the original size.
    fn within(&self) -> bool {
        sum(&[self.filled, self.cancelled, self.lost]).is_some_and(|x| x <= self.orig)
    }
}

/// A pending fill, as the auditor saw it trade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AFill {
    /// The first fill of the matching pass that made it.
    first: FillId,
    ts: u64,
    taker: OrderId,
    maker: OrderId,
    buyer: AccountId,
    seller: AccountId,
    price: u64,
    qty: u64,
}

/// Adds `sign` times `f`'s lots and notional to the buyer's and seller's
/// (position, quote) in `accounts`; `None`, changing nothing, on overflow.
fn shift(accounts: &mut BTreeMap<AccountId, (i128, i128)>, f: &AFill, sign: i128) -> Option<()> {
    if f.buyer == f.seller {
        return Some(());
    }
    let notional = i128::try_from(u128::from(f.price).checked_mul(u128::from(f.qty))?).ok()?;
    let lots = i128::from(f.qty).checked_mul(sign)?;
    let notional = notional.checked_mul(sign)?;
    let b = accounts.get(&f.buyer).copied().unwrap_or_default();
    let s = accounts.get(&f.seller).copied().unwrap_or_default();
    let b = (b.0.checked_add(lots)?, b.1.checked_sub(notional)?);
    let s = (s.0.checked_sub(lots)?, s.1.checked_add(notional)?);
    accounts.insert(f.buyer, b);
    accounts.insert(f.seller, s);
    Some(())
}

/// An order waiting out the speed bump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiting {
    qty: u64,
    release_ts: u64,
    account: AccountId,
    signer: Signer,
    reduce_only: bool,
    /// An IOC: outside its account's open-order cap.
    ioc: bool,
    coid: u64,
}

/// The auditor's names for an account's seen-set streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum St {
    Own,
    Liq,
    Cancel,
}

impl St {
    fn engine(self) -> Stream {
        match self {
            St::Own => Stream::AccountOrders,
            St::Liq => Stream::LiquidatorOrders,
            St::Cancel => Stream::Cancels,
        }
    }
}

/// The market, rebuilt from output events.
#[derive(Clone, Debug, Default)]
struct Shadow {
    book: BTreeMap<OrderId, Resting>,
    delayed: BTreeMap<OrderId, Waiting>,
    ledger: BTreeMap<OrderId, Ledger>,
    /// Live (position, quote): every fill not rolled back.
    accounts: BTreeMap<AccountId, (i128, i128)>,
    /// Settled (position, quote): finalized fills only.
    settled: BTreeMap<AccountId, (i128, i128)>,
    pending: BTreeMap<FillId, AFill>,
    /// Maker-at-fault reverts in a row, per taker with pending fills.
    reverts: BTreeMap<OrderId, u64>,
    /// Cancelled takers that still have pending fills.
    ended: BTreeSet<OrderId>,
    /// Pending fills per taker and per maker order.
    taker_fills: BTreeMap<OrderId, u64>,
    maker_fills: BTreeMap<OrderId, u64>,
    /// Takers whose last pending fill went in this input.
    freed: Vec<OrderId>,
}

fn count(m: &mut BTreeMap<OrderId, u64>, id: OrderId, up: bool) {
    let n = m.get(&id).copied().unwrap_or_default();
    let n = if up {
        n.saturating_add(1)
    } else {
        n.saturating_sub(1)
    };
    if n == 0 {
        m.remove(&id);
    } else {
        m.insert(id, n);
    }
}

impl Shadow {
    fn add_fill(&mut self, id: FillId, f: AFill) {
        count(&mut self.taker_fills, f.taker, true);
        count(&mut self.maker_fills, f.maker, true);
        self.pending.insert(id, f);
    }

    fn take_fill(&mut self, id: FillId) -> Option<AFill> {
        let f = self.pending.remove(&id)?;
        count(&mut self.taker_fills, f.taker, false);
        count(&mut self.maker_fills, f.maker, false);
        if !self.taker_fills.contains_key(&f.taker) {
            self.freed.push(f.taker);
        }
        Some(f)
    }

    /// Drops the revert count and ended mark of takers left with no
    /// pending fill.
    fn prune_freed(&mut self) {
        for t in std::mem::take(&mut self.freed) {
            if !self.taker_fills.contains_key(&t) {
                self.reverts.remove(&t);
                self.ended.remove(&t);
            }
        }
    }

    /// A cancel ends a taker that still has pending fills and nothing
    /// resting, unless it is an IOC remainder.
    fn note_cancel(&mut self, order: OrderId, reason: CancelReason) {
        if reason != CancelReason::IocRemainder
            && self.taker_fills.contains_key(&order)
            && !self.book.contains_key(&order)
        {
            self.reverts.remove(&order);
            self.ended.insert(order);
        }
    }
    /// Best resting order on `side`, by a direct scan: best price, then
    /// lowest priority. Deliberately not the engine's key encoding.
    fn best(&self, side: Side) -> Option<(OrderId, Resting)> {
        let it = self.book.iter().filter(|(_, r)| r.side == side);
        match side {
            Side::Buy => it.min_by_key(|(_, r)| (Reverse(r.price), r.priority)),
            Side::Sell => it.min_by_key(|(_, r)| (r.price, r.priority)),
        }
        .map(|(id, r)| (*id, *r))
    }

    /// Does `o` cross a live maker of another account?
    fn crosses_others_live(&self, o: &NewOrder, ts: u64) -> bool {
        self.book.values().any(|r| {
            r.side == o.side.opposite()
                && crosses(o.side, o.price.0, r.price)
                && r.expiry > ts
                && r.account != o.account
        })
    }

    /// Does `o` cross an expired maker?
    fn crosses_expired(&self, o: &NewOrder, ts: u64) -> bool {
        self.book.values().any(|r| {
            r.side == o.side.opposite() && crosses(o.side, o.price.0, r.price) && r.expiry <= ts
        })
    }

    /// The account's live order it signed with client order id `coid`.
    fn live_by_coid(&self, a: AccountId, coid: u64) -> Option<OrderId> {
        let resting = self
            .book
            .iter()
            .find(|(_, r)| r.account == a && r.coid == coid)
            .map(|(id, _)| *id);
        resting.or_else(|| {
            self.delayed
                .iter()
                .find(|(_, w)| w.account == a && w.signer == Signer::Account && w.coid == coid)
                .map(|(id, _)| *id)
        })
    }

    /// Is a liquidator order for `a` with client order id `coid` waiting?
    fn live_liquidation(&self, a: AccountId, coid: u64) -> bool {
        self.delayed
            .values()
            .any(|w| w.account == a && w.signer == Signer::Liquidator && w.coid == coid)
    }

    fn position(&self, a: AccountId) -> i128 {
        self.accounts.get(&a).map_or(0, |x| x.0)
    }

    /// Accounts of the orders the open-order caps count: all resting orders
    /// and the waiting ones that are not reduce-only.
    fn capped(&self) -> Vec<AccountId> {
        let resting = self.book.values().map(|r| r.account);
        let waiting = self
            .delayed
            .values()
            .filter(|w| !w.reduce_only)
            .map(|w| w.account);
        resting.chain(waiting).collect()
    }

    fn open_orders(&self) -> u64 {
        len64(self.capped().len())
    }

    /// Orders the per-account cap counts: resting orders and waiting orders
    /// that are neither reduce-only nor IOC.
    fn account_orders(&self, a: AccountId) -> u64 {
        let resting = self.book.values().filter(|r| r.account == a).count();
        let waiting = self
            .delayed
            .values()
            .filter(|w| w.account == a && !w.reduce_only && !w.ioc)
            .count();
        len64(resting.saturating_add(waiting))
    }

    /// The account's waiting IOCs.
    fn account_iocs(&self, a: AccountId) -> u64 {
        len64(
            self.delayed
                .values()
                .filter(|w| w.account == a && w.ioc)
                .count(),
        )
    }

    /// Waiting reduce-only orders of one (account, signer) pair.
    fn reduce_only_waiting(&self, a: AccountId, signer: Signer) -> u64 {
        let n = self
            .delayed
            .values()
            .filter(|w| w.reduce_only && w.account == a && w.signer == signer)
            .count();
        len64(n)
    }
}

fn crosses(side: Side, limit: u64, maker: u64) -> bool {
    match side {
        Side::Buy => maker <= limit,
        Side::Sell => maker >= limit,
    }
}

/// Lots a reduce-only order on `side` could reduce from position `pos`.
fn reducible(side: Side, pos: i128) -> u64 {
    let r = match side {
        Side::Sell => pos.max(0),
        Side::Buy => 0i128.saturating_sub(pos).max(0),
    };
    u64::try_from(r).unwrap_or(u64::MAX)
}

/// Counts of what the auditor saw, one field per kind of event.
#[derive(Clone, Copy, Debug, Default)]
pub struct Coverage {
    pub trades: u64,
    pub multi_level_sweeps: u64,
    pub rested: u64,
    pub delayed: u64,
    pub released: u64,
    pub released_at_exact_due_time: u64,
    pub finalized: u64,
    pub maker_faults: u64,
    pub taker_faults: u64,
    /// Fills reverted with a taker at fault, beyond the named one.
    pub taker_fault_siblings: u64,
    pub stale_reverts: u64,
    pub rematched: u64,
    pub too_many_reverts: u64,
    pub taker_ended: u64,
    pub pending_full: u64,
    pub id_taken: u64,
    pub fill_not_pending: u64,
    pub checkpoints: u64,
    pub rejected: u64,
    pub self_trade_taker_cancels: u64,
    pub self_trade_maker_cancels_then_fill: u64,
    pub reduce_only_fills: u64,
    pub reduce_only_cancels: u64,
    pub book_full: u64,
    pub too_many_open_orders: u64,
    pub overflow_cancels: u64,
    pub account_full: u64,
    pub too_many_account_orders: u64,
    pub reduce_only_pending: u64,
    pub reduce_only_own_maker_cancels: u64,
    pub post_only_would_cross: u64,
    pub post_only_rested: u64,
    pub equal_timestamps: u64,
    pub unknown_account: u64,
    pub liquidator_not_reduce_only: u64,
    pub bad_expiry: u64,
    pub expired_rejects: u64,
    pub outside_window: u64,
    pub bad_signature: u64,
    pub replayed: u64,
    pub too_many_recent: u64,
    pub expired_makers: u64,
    pub expired_at_release: u64,
    pub liquidations_accepted: u64,
    pub ids_pruned: u64,
    pub liquidation_cancel_refused: u64,
    pub duplicate_client_order_id: u64,
    pub post_only_past_expired_maker: u64,
    /// A post-only order cancelled one of its own crossing orders.
    pub post_only_own_cancels: u64,
    /// An IOC started waiting while its account was at its cap.
    pub ioc_past_account_cap: u64,
    /// An IOC refused at its account's IOC cap.
    pub ioc_cap_refusals: u64,
    pub quota_watermark_refusals: u64,
    /// Refused because the stream already keeps twice its quota of ids.
    pub kept_ids_cap: u64,
    pub final_refusal_resent: u64,
    pub cancels_accepted: u64,
    /// Signature verdicts taken from [`Auditor::precheck`].
    pub signatures_prechecked: u64,
}

impl Coverage {
    /// Adds `c`'s counts to these (the randomized tests sum their logs').
    pub fn add(&mut self, c: &Coverage) {
        macro_rules! add { ($($f:ident),*) => { $( self.$f = self.$f.saturating_add(c.$f); )* } }
        add!(
            trades,
            multi_level_sweeps,
            rested,
            delayed,
            released,
            released_at_exact_due_time,
            finalized,
            maker_faults,
            taker_faults,
            taker_fault_siblings,
            stale_reverts,
            rematched,
            too_many_reverts,
            taker_ended,
            pending_full,
            id_taken,
            fill_not_pending,
            checkpoints,
            rejected,
            self_trade_taker_cancels,
            self_trade_maker_cancels_then_fill,
            reduce_only_fills,
            reduce_only_cancels,
            book_full,
            too_many_open_orders,
            overflow_cancels,
            account_full,
            too_many_account_orders,
            reduce_only_pending,
            reduce_only_own_maker_cancels,
            post_only_would_cross,
            post_only_rested,
            equal_timestamps,
            unknown_account,
            liquidator_not_reduce_only,
            bad_expiry,
            expired_rejects,
            outside_window,
            bad_signature,
            replayed,
            too_many_recent,
            expired_makers,
            expired_at_release,
            liquidations_accepted,
            ids_pruned,
            liquidation_cancel_refused,
            duplicate_client_order_id,
            post_only_past_expired_maker,
            post_only_own_cancels,
            ioc_past_account_cap,
            ioc_cap_refusals,
            quota_watermark_refusals,
            final_refusal_resent,
            cancels_accepted,
            signatures_prechecked
        );
    }
}

/// The order currently being matched within one input event.
#[derive(Clone, Copy, Debug)]
struct TakerCtx {
    id: OrderId,
    /// Time stamped on this taker's records.
    ts: u64,
    /// Arrived in this input with a speed bump on: the only allowed next
    /// record is `Delayed`.
    must_delay: bool,
    first_price: Option<u64>,
    multi_level: bool,
    stp_maker_cancelled: bool,
    /// Lots a revert gave back, matched again at once.
    rematch: bool,
    /// This pass's first fill.
    first: Option<FillId>,
}

/// The independent model of the market, fed one input and its outputs at a
/// time.
#[derive(Clone, Debug)]
pub struct Auditor {
    cfg: Config,
    header: Header,
    /// Account keys and the liquidator key, decoded once.
    keys: BTreeMap<AccountId, VerifyingKey>,
    liquidator: Option<VerifyingKey>,
    /// The replay seen-set: id -> (time it counts against the quota from,
    /// time it blocks the id from). Not rolled back.
    seen: BTreeMap<(AccountId, St, u64), (u64, u64)>,
    /// The same entries by blocking time.
    seen_by_time: BTreeSet<(u64, (AccountId, St, u64))>,
    /// Per stream, the quota times of its entries.
    used: BTreeMap<(AccountId, St), Vec<u64>>,
    /// Per stream, the latest creation time refused for a full quota.
    watermark: BTreeMap<(AccountId, St), u64>,
    /// The bound of the last pruning: `now - 5 min` at the last signed
    /// input that reached the seen-set check.
    prune_bound: u64,
    /// Every signed input refused for a final reason, by creation time.
    /// Pruned once the clock is past the window.
    final_refusals: BTreeMap<u64, BTreeSet<InputBody>>,
    /// What the seen-set says about the current input, once it passed the
    /// stateless checks: `Some(reason)` means it must be refused.
    seen_verdict: Option<RejectReason>,
    /// Every accepted `NewOrder`, by its sequence number. Not rolled back.
    inputs: BTreeMap<OrderId, NewOrder>,
    s: Shadow,
    next_checkpoint: u64,
    /// The last fill id; ids strictly increase, even across a rollback.
    last_fill: Option<FillId>,
    /// Reducible size of each reduce-only order when it started matching.
    ro_start: BTreeMap<OrderId, u64>,
    max_priority: Option<u64>,
    /// Signature verdicts from [`Auditor::precheck`]: sequence number ->
    /// (the event, its verdict).
    prechecked: BTreeMap<u64, (InputEvent, bool)>,
    /// Time of the last input that passed the stateless checks.
    input_ts: Option<u64>,
    last_out_ts: u64,
    cov: Coverage,
}

impl Auditor {
    /// An auditor for a log with `header`.
    #[must_use]
    pub fn new(header: &Header) -> Auditor {
        let keys = header
            .accounts
            .iter()
            .filter_map(|(a, k)| VerifyingKey::from_bytes(k).ok().map(|k| (*a, k)))
            .collect();
        Auditor {
            cfg: header.config,
            header: header.clone(),
            keys,
            liquidator: VerifyingKey::from_bytes(&header.liquidator).ok(),
            seen: BTreeMap::new(),
            seen_by_time: BTreeSet::new(),
            used: BTreeMap::new(),
            watermark: BTreeMap::new(),
            prune_bound: 0,
            final_refusals: BTreeMap::new(),
            seen_verdict: None,
            inputs: BTreeMap::new(),
            s: Shadow::default(),
            next_checkpoint: 0,
            last_fill: None,
            ro_start: BTreeMap::new(),
            max_priority: None,
            prechecked: BTreeMap::new(),
            input_ts: None,
            last_out_ts: 0,
            cov: Coverage::default(),
        }
    }

    /// What the auditor has seen so far.
    #[must_use]
    pub fn coverage(&self) -> Coverage {
        self.cov
    }

    /// Checks the signatures of `events`, the inputs from sequence number
    /// `first_seq` on, on several threads, for [`Auditor::observe`] to use.
    pub fn precheck(&mut self, first_seq: u64, events: &[InputEvent]) {
        let (keys, liquidator, d) = (&self.keys, self.liquidator.as_ref(), self.header.domain);
        let verdicts =
            vme_engine::par::map(events, |ev| (*ev, signature_ok(keys, liquidator, d, ev)));
        let mut seq = first_seq;
        for (ev, ok) in verdicts {
            if let Some(ok) = ok {
                self.prechecked.insert(seq, (ev, ok));
            }
            seq = seq.saturating_add(1);
        }
    }

    /// Audits input `ev` (sequence `seq`) and the records `out` it caused;
    /// the error is the first rule the engine broke.
    pub fn observe(
        &mut self,
        seq: u64,
        ev: &InputEvent,
        out: &[OutputRecord],
    ) -> Result<(), Violation> {
        self.check_event(seq, ev, out).map_err(|message| Violation {
            input_seq: seq,
            message,
        })
    }

    /// Compares the engine's whole state with the auditor's own copy; the
    /// error is the first difference. `seq` names the input it follows.
    pub fn compare(&self, seq: u64, eng: &Engine) -> Result<(), Violation> {
        self.check_state(eng).map_err(|message| Violation {
            input_seq: seq,
            message,
        })
    }

    fn input(&self, id: OrderId) -> R<NewOrder> {
        self.inputs
            .get(&id)
            .copied()
            .ok_or_else(|| format!("{id:?} has no NewOrder input"))
    }

    fn ledger(&self, id: OrderId) -> R<Ledger> {
        self.s
            .ledger
            .get(&id)
            .copied()
            .ok_or_else(|| format!("{id:?} has no ledger"))
    }

    /// The reject the engine must give before looking at any state: time,
    /// ranges, registry, signer, expiry, window, signature.
    fn stateless_reject(&mut self, seq: u64, ev: &InputEvent) -> Option<RejectReason> {
        let pre = self
            .prechecked
            .remove(&seq)
            .filter(|(e, _)| e == ev)
            .map(|(_, ok)| ok);
        let mut used = false;
        if self.input_ts.is_some_and(|t| ev.ts.0 < t) {
            return Some(RejectReason::TimestampDecreased);
        }
        let now = ev.ts.0;
        let d = self.header.domain;
        let r = match ev.body {
            InputBody::NewOrder(o, sig) => {
                if o.price.0 == 0 || o.price > self.cfg.max_price {
                    return Some(RejectReason::PriceOutOfRange);
                }
                if o.qty.0 == 0 || o.qty > self.cfg.max_qty {
                    return Some(RejectReason::QtyOutOfRange);
                }
                if !self.header.accounts.contains_key(&o.account) {
                    bump(&mut self.cov.unknown_account);
                    return Some(RejectReason::UnknownAccount);
                }
                let key = match o.signer {
                    Signer::Account => self.keys.get(&o.account),
                    Signer::Liquidator if o.kind == OrderKind::ReduceOnlyIoc => {
                        self.liquidator.as_ref()
                    }
                    Signer::Liquidator => {
                        bump(&mut self.cov.liquidator_not_reduce_only);
                        return Some(RejectReason::LiquidatorNotReduceOnly);
                    }
                };
                let (c, e) = (o.creation_ts.0, o.expiry_ts.0);
                if e <= c || e > c.saturating_add(LIFETIME_NS) {
                    Some(RejectReason::BadExpiry)
                } else if e <= now {
                    Some(RejectReason::Expired)
                } else if !in_window(c, now) {
                    Some(RejectReason::OutsideWindow)
                } else if !{
                    used = pre.is_some();
                    pre.unwrap_or_else(|| verifies(key, &order_bytes(d, &o), &sig))
                } {
                    Some(RejectReason::BadSignature)
                } else {
                    None
                }
            }
            InputBody::Cancel(c, sig) => {
                if self.header.accounts.contains_key(&c.account) {
                    if !in_window(c.creation_ts.0, now) {
                        Some(RejectReason::OutsideWindow)
                    } else if !{
                        used = pre.is_some();
                        pre.unwrap_or_else(|| {
                            verifies(self.keys.get(&c.account), &cancel_bytes(d, &c), &sig)
                        })
                    } {
                        Some(RejectReason::BadSignature)
                    } else {
                        None
                    }
                } else {
                    Some(RejectReason::UnknownAccount)
                }
            }
            _ => None,
        };
        if used {
            bump(&mut self.cov.signatures_prechecked);
        }
        match r {
            Some(RejectReason::UnknownAccount) => bump(&mut self.cov.unknown_account),
            Some(RejectReason::BadExpiry) => bump(&mut self.cov.bad_expiry),
            Some(RejectReason::Expired) => bump(&mut self.cov.expired_rejects),
            Some(RejectReason::OutsideWindow) => bump(&mut self.cov.outside_window),
            Some(RejectReason::BadSignature) => bump(&mut self.cov.bad_signature),
            _ => {}
        }
        r
    }

    /// The seen-set check for a signed input that passed the stateless
    /// checks; records the input if it is not refused.
    fn seen_check(&mut self, ev: &InputEvent) -> Option<RejectReason> {
        let (key, created) = match ev.body {
            InputBody::NewOrder(o, _) => {
                let st = match o.signer {
                    Signer::Account => St::Own,
                    Signer::Liquidator => St::Liq,
                };
                ((o.account, st, o.client_order_id), o.creation_ts.0)
            }
            InputBody::Cancel(c, _) => {
                ((c.account, St::Cancel, c.client_order_id), c.creation_ts.0)
            }
            _ => return None,
        };
        let now = ev.ts.0;
        let bound = now.saturating_sub(PAST_NS);
        self.prune_bound = bound;
        while let Some(&(t, old)) = self.seen_by_time.first() {
            if t >= bound {
                break;
            }
            self.seen_by_time.pop_first();
            if self.seen.remove(&old).is_some() {
                bump(&mut self.cov.ids_pruned);
            }
        }
        if let Some((counted, blocked)) = self.seen.get(&key).copied() {
            bump(&mut self.cov.replayed);
            // A replay refusal keeps the id blocked until the refused input
            // has left the window too.
            if created > blocked {
                self.seen_by_time.remove(&(blocked, key));
                self.seen_by_time.insert((created, key));
                self.seen.insert(key, (counted, created));
            }
            return Some(RejectReason::Replayed);
        }
        let stream = (key.0, key.1);
        let used = match self.used.get_mut(&stream) {
            Some(times) => {
                times.retain(|t| *t >= bound);
                u64::try_from(times.len()).unwrap_or(u64::MAX)
            }
            None => 0,
        };
        if self.watermark.get(&stream).is_some_and(|w| created <= *w) {
            bump(&mut self.cov.too_many_recent);
            if used < self.cfg.max_recent_orders_per_key {
                bump(&mut self.cov.quota_watermark_refusals);
            }
            return Some(RejectReason::TooManyRecentOrders);
        }
        // Every entry the stream keeps, counted or only blocking an id.
        let held = self
            .seen
            .range((key.0, key.1, 0)..=(key.0, key.1, u64::MAX))
            .count();
        let held = u64::try_from(held).unwrap_or(u64::MAX);
        let quota = self.cfg.max_recent_orders_per_key;
        if used >= quota || held >= quota.saturating_mul(2) {
            bump(&mut self.cov.too_many_recent);
            if used < quota {
                bump(&mut self.cov.kept_ids_cap);
            }
            self.watermark.insert(stream, created);
            return Some(RejectReason::TooManyRecentOrders);
        }
        let kept = created.max(now);
        self.seen.insert(key, (kept, kept));
        self.seen_by_time.insert((kept, key));
        self.used.entry(stream).or_default().push(kept);
        None
    }

    /// Is this refusal final, so the same signed input may never be
    /// accepted later? `clock` is the last input that passed stateless checks.
    fn is_final(ev: &InputEvent, reason: RejectReason, clock: u64) -> bool {
        let (created, expiry) = match ev.body {
            InputBody::NewOrder(o, _) => (o.creation_ts.0, Some(o.expiry_ts.0)),
            InputBody::Cancel(c, _) => (c.creation_ts.0, None),
            _ => return false,
        };
        match reason {
            RejectReason::TimestampDecreased => false,
            RejectReason::Expired => expiry.is_some_and(|e| e <= clock),
            RejectReason::OutsideWindow => created < clock.saturating_sub(PAST_NS),
            _ => true,
        }
    }

    /// Audits the output records `out` that input `ev` (sequence `seq`)
    /// produced.
    fn check_event(&mut self, seq: u64, ev: &InputEvent, out: &[OutputRecord]) -> R {
        if let InputBody::NewOrder(o, _) = ev.body {
            // Only accepted orders are kept (memory grows with what the
            // engine accepted, not with what a log throws at it).
            if out.iter().any(|r| {
                r.event
                    == OutputEvent::Accepted {
                        order: OrderId(seq),
                    }
            }) {
                self.inputs.insert(OrderId(seq), o);
            }
        }
        // A signed input refused for a final reason stays refused.
        let signed = matches!(ev.body, InputBody::NewOrder(..) | InputBody::Cancel(..));
        let created = match ev.body {
            InputBody::NewOrder(o, _) => o.creation_ts.0,
            InputBody::Cancel(c, _) => c.creation_ts.0,
            _ => 0,
        };
        let was_final = signed
            && self
                .final_refusals
                .get(&created)
                .is_some_and(|s| s.contains(&ev.body));
        if was_final {
            bump(&mut self.cov.final_refusal_resent);
        }
        let own_reject = out.iter().find_map(|r| match r.event {
            OutputEvent::Rejected { reason } => Some(reason),
            _ => None,
        });
        if signed {
            let clock = self.input_ts.unwrap_or(0);
            match own_reject {
                Some(reason) if Self::is_final(ev, reason, clock) => {
                    self.final_refusals
                        .entry(created)
                        .or_default()
                        .insert(ev.body);
                }
                Some(_) => {}
                None => ensure!(!was_final, "finally refused input accepted: {ev:?}"),
            }
        }
        for rec in out {
            ensure_eq!(
                rec.input_seq,
                seq,
                "record tagged with wrong input: {rec:?}"
            );
        }
        // Output per input is bounded by the caps, plus up to two waiting
        // reduce-only orders per account, plus the stale reverts.
        let n = len64(self.header.accounts.len());
        let bound = n
            .saturating_mul(2)
            .saturating_add(self.cfg.max_open_orders)
            .saturating_mul(7)
            .saturating_add(8)
            .saturating_add(self.cfg.max_pending_fills);
        ensure!(
            len64(out.len()) <= bound,
            "{} records for one input > {bound}",
            out.len()
        );

        // Stateless rejects: exactly one Rejected record, no other effect.
        if let Some(reason) = self.stateless_reject(seq, ev) {
            bump(&mut self.cov.rejected);
            ensure_eq!(
                out.iter().map(|r| r.event).collect::<Vec<_>>(),
                vec![OutputEvent::Rejected { reason }],
                "stateless reject expected"
            );
            return Ok(());
        }
        if self.input_ts == Some(ev.ts.0) {
            bump(&mut self.cov.equal_timestamps);
        }
        self.input_ts = Some(ev.ts.0);
        // Final refusals created before the window are dropped.
        let window = ev.ts.0.saturating_sub(PAST_NS);
        if self
            .final_refusals
            .first_key_value()
            .is_some_and(|(t, _)| *t < window)
        {
            self.final_refusals = self.final_refusals.split_off(&window);
        }
        self.seen_verdict = self.seen_check(ev);

        // Delayed orders due at this input, in the order they must release.
        let mut due: Vec<(OrderId, u64)> = self
            .s
            .delayed
            .iter()
            .filter(|(_, w)| w.release_ts <= ev.ts.0)
            .map(|(id, w)| (*id, w.release_ts))
            .collect();
        due.reverse(); // pop from the back = smallest id first

        let mut taker: Option<TakerCtx> = None;
        let mut body_outcomes = 0usize;
        // The records a rollback's own effects are known to cause, in order.
        let mut expect: VecDeque<OutputEvent> = VecDeque::new();
        for rec in out {
            let ts = rec.ts.0;
            ensure!(ts >= self.last_out_ts, "output time went back: {rec:?}");
            self.last_out_ts = ts;
            if let Some(want) = expect.pop_front() {
                ensure_eq!(rec.event, want, "wrong record after a rollback");
                ensure_eq!(ts, ev.ts.0);
                if let OutputEvent::Rematched { order, .. } = want {
                    bump(&mut self.cov.rematched);
                    taker = Some(TakerCtx {
                        id: order,
                        ts,
                        must_delay: false,
                        first_price: None,
                        multi_level: false,
                        stp_maker_cancelled: false,
                        rematch: true,
                        first: None,
                    });
                }
                if let OutputEvent::Cancelled { order, reason, .. } = want {
                    self.s.note_cancel(order, reason);
                }
                continue;
            }
            match rec.event {
                OutputEvent::Released { order } => {
                    bump(&mut self.cov.released);
                    let (id, release_ts) = due.pop().need("release of an order not due")?;
                    ensure_eq!(order, id, "delayed orders must release in id order");
                    ensure!(body_outcomes == 0, "release after the input's own effect");
                    ensure_eq!(ts, release_ts, "wrong release time");
                    ensure_eq!(self.stale_next(ts), None, "stale fill not reverted");
                    if ts == ev.ts.0 && release_ts == ev.ts.0 {
                        bump(&mut self.cov.released_at_exact_due_time);
                    }

                    self.s
                        .delayed
                        .remove(&order)
                        .need("release of an order not waiting")?;
                    self.close_taker(&mut taker)?;
                    taker = Some(TakerCtx {
                        id: order,
                        ts,
                        must_delay: false,
                        first_price: None,
                        multi_level: false,
                        stp_maker_cancelled: false,
                        rematch: false,
                        first: None,
                    });
                    if self.input(order)?.expiry_ts.0 > ts {
                        self.start_ro(order)?;
                    }
                }
                OutputEvent::Accepted { order } => {
                    self.own_effect(&mut body_outcomes, ev.ts.0)?;
                    ensure!(due.is_empty(), "input handled before all due releases");
                    ensure_eq!(ts, ev.ts.0);
                    self.close_taker(&mut taker)?;
                    let o = self.input(order)?;
                    ensure_eq!(self.seen_verdict, None, "accepted a replayed order");
                    let refusal = self.order_refusal(ev.ts.0, &o);
                    ensure_eq!(refusal, None, "accepted an order that must be refused");
                    if o.signer == Signer::Liquidator {
                        bump(&mut self.cov.liquidations_accepted);
                    }
                    self.accepted(seq, order)?;
                    // Every order waits except post-only, which must not cross
                    // another account's live maker and rests at once.
                    let post_only = o.kind == OrderKind::PostOnly;
                    if post_only {
                        ensure!(
                            !self.s.crosses_others_live(&o, ev.ts.0),
                            "post-only accepted though it crosses another account"
                        );
                        if self.s.crosses_expired(&o, ev.ts.0) {
                            bump(&mut self.cov.post_only_past_expired_maker);
                        }
                    }
                    let must_delay = self.cfg.speed_bump_ns > 0 && !post_only;
                    taker = Some(TakerCtx {
                        id: order,
                        ts,
                        must_delay,
                        first_price: None,
                        multi_level: false,
                        stp_maker_cancelled: false,
                        rematch: false,
                        first: None,
                    });
                    if !must_delay {
                        self.start_ro(order)?;
                    }
                }
                OutputEvent::Delayed { order, release_ts } => {
                    bump(&mut self.cov.delayed);
                    let ctx = taker.take().need("Delayed without Accepted")?;
                    ensure_eq!(ctx.id, order);
                    // Every new order waits when the bump is on.
                    ensure!(ctx.must_delay, "delayed with no speed bump");
                    let due_at = ev.ts.0.checked_add(self.cfg.speed_bump_ns);
                    ensure_eq!(Some(release_ts.0), due_at);
                    let o = self.input(order)?;
                    if o.kind == OrderKind::ReduceOnlyIoc {
                        // One waiting reduce-only order per account, outside
                        // the open-order caps.
                        ensure_eq!(self.s.reduce_only_waiting(o.account, o.signer), 0);
                    } else if o.kind == OrderKind::Ioc {
                        // Outside the per-account cap, inside the global one,
                        // and under its own per-account IOC cap.
                        ensure!(self.s.open_orders() < self.cfg.max_open_orders);
                        ensure!(
                            self.s.account_iocs(o.account) < self.cfg.max_open_orders_per_account,
                            "IOC accepted past its account's IOC cap"
                        );
                        if self.s.account_orders(o.account) >= self.cfg.max_open_orders_per_account
                        {
                            bump(&mut self.cov.ioc_past_account_cap);
                        }
                    } else {
                        ensure!(self.s.open_orders() < self.cfg.max_open_orders);
                        ensure!(
                            self.s.account_orders(o.account) < self.cfg.max_open_orders_per_account
                        );
                    }
                    let q = self.input(order)?.qty.0;
                    let w = Waiting {
                        qty: q,
                        release_ts: release_ts.0,
                        account: o.account,
                        signer: o.signer,
                        reduce_only: o.kind == OrderKind::ReduceOnlyIoc,
                        ioc: o.kind == OrderKind::Ioc,
                        coid: o.client_order_id,
                    };
                    self.s.delayed.insert(order, w);
                }
                OutputEvent::Trade(t) => {
                    let ctx = taker.as_mut().need("trade without a taker")?;
                    ensure!(!ctx.must_delay, "order traded on arrival despite bump");
                    ensure!(
                        self.input(ctx.id)?.kind != OrderKind::PostOnly,
                        "a post-only order traded"
                    );
                    ensure_eq!(t.taker_order, ctx.id, "trade for the wrong taker");
                    ensure_eq!(ts, ctx.ts);
                    match ctx.first_price {
                        None => ctx.first_price = Some(t.price.0),
                        Some(p) if p != t.price.0 => ctx.multi_level = true,
                        Some(_) => {}
                    }
                    if ctx.stp_maker_cancelled {
                        // Under CancelBoth the taker goes right after its own
                        // maker, unless it is reduce-only.
                        let ro = self.input(ctx.id)?.kind == OrderKind::ReduceOnlyIoc;
                        ensure!(
                            ro || self.cfg.self_trade != SelfTradePolicy::CancelBoth,
                            "CancelBoth kept matching after cancelling the own maker"
                        );
                        bump(&mut self.cov.self_trade_maker_cancels_then_fill);
                        ctx.stp_maker_cancelled = false;
                    }
                    // Each fill is as large as the rules allow: the taker's
                    // open lots, the maker's lots, and what still reduces.
                    let first = *ctx.first.get_or_insert(t.fill);
                    let c = *ctx;
                    let (_, _, q) = self.next_fill(&c)?.need("a trade with no fill due")?;
                    ensure_eq!(t.qty.0, q, "fill smaller than the rules give");
                    self.trade(first, t, ts)?;
                }
                OutputEvent::Rested {
                    order,
                    side,
                    price,
                    remaining,
                    priority,
                } => {
                    let ctx = taker.as_ref().need("Rested without a taker")?;
                    ensure!(!ctx.must_delay, "order rested despite bump");
                    ensure_eq!((ctx.id, ts), (order, ctx.ts));
                    self.rested(order, side, price.0, remaining.0, priority)?;
                    self.close_taker(&mut taker)?;
                }
                OutputEvent::Cancelled {
                    order,
                    remaining,
                    reason,
                } => {
                    if reason == CancelReason::UserCancel {
                        ensure_eq!(self.seen_verdict, None, "replayed cancel applied");
                        bump(&mut self.cov.cancels_accepted);
                        self.own_effect(&mut body_outcomes, ev.ts.0)?;
                        ensure!(due.is_empty());
                        ensure_eq!(ts, ev.ts.0);
                        self.close_taker(&mut taker)?;
                    } else {
                        let ctx = taker.as_mut().need("cancel without a taker")?;
                        ensure!(!ctx.must_delay, "order cancelled despite bump");
                        ensure_eq!(ts, ctx.ts);
                        if reason == CancelReason::SelfTradeMaker {
                            ctx.stp_maker_cancelled = true;
                        }
                    }
                    let ctx = taker;
                    self.cancelled(ev, ctx, order, remaining.0, reason)?;
                    if reason == CancelReason::SelfTradeTaker {
                        // The taker followed its own maker, as CancelBoth
                        // requires; checked in `cancelled`.
                        if let Some(t) = taker.as_mut() {
                            t.stp_maker_cancelled = false;
                        }
                    }
                    if ctx.is_some_and(|c| c.id == order) {
                        self.close_taker(&mut taker)?;
                    }
                }
                OutputEvent::Rejected { reason } => {
                    self.own_effect(&mut body_outcomes, ev.ts.0)?;
                    bump(&mut self.cov.rejected);
                    ensure!(due.is_empty());
                    ensure_eq!(ts, ev.ts.0);
                    self.close_taker(&mut taker)?;
                    self.stateful_reject(ev, reason)?;
                }
                OutputEvent::FillRolledBack {
                    fill,
                    reason: RevertReason::Stale,
                } => {
                    ensure!(
                        body_outcomes == 0,
                        "stale revert after the input's own effect"
                    );
                    let at = due.last().map_or(ev.ts.0, |(_, r)| *r);
                    ensure_eq!(ts, at, "stale revert at the wrong time");
                    self.close_taker(&mut taker)?;
                    ensure_eq!(self.stale_next(at), Some(fill), "wrong stale revert");
                    bump(&mut self.cov.stale_reverts);
                    self.revert(fill, false)?;
                }
                OutputEvent::FillRolledBack { fill, reason } => {
                    self.own_effect(&mut body_outcomes, ev.ts.0)?;
                    ensure!(due.is_empty());
                    ensure_eq!(ts, ev.ts.0);
                    self.close_taker(&mut taker)?;
                    let InputBody::Rollback {
                        fill: named,
                        at_fault,
                    } = ev.body
                    else {
                        fail!("FillRolledBack for {ev:?}")
                    };
                    match at_fault {
                        Fault::Taker => {
                            ensure_eq!(reason, RevertReason::TakerAtFault);
                            bump(&mut self.cov.taker_faults);
                            let fills = self.same_match(named)?;
                            ensure_eq!(fills.first(), Some(&fill), "not the match's first fill");
                            for f in &fills {
                                self.revert(*f, false)?;
                            }
                            for f in fills.iter().skip(1) {
                                bump(&mut self.cov.taker_fault_siblings);
                                expect.push_back(OutputEvent::FillRolledBack { fill: *f, reason });
                            }
                        }
                        Fault::Maker => {
                            ensure_eq!(reason, RevertReason::MakerAtFault);
                            ensure_eq!(fill, named);
                            bump(&mut self.cov.maker_faults);
                            self.maker_fault(fill, ts, &mut expect)?;
                        }
                    }
                }
                OutputEvent::FillFinalized { fill } => {
                    self.own_effect(&mut body_outcomes, ev.ts.0)?;
                    ensure!(due.is_empty());
                    ensure_eq!(ts, ev.ts.0);
                    self.close_taker(&mut taker)?;
                    ensure_eq!(ev.body, InputBody::Finalize { fill });
                    bump(&mut self.cov.finalized);
                    let f = self
                        .s
                        .take_fill(fill)
                        .need("finalize of a fill not pending")?;
                    shift(&mut self.s.settled, &f, 1).need("settled balance overflow")?;
                    self.s.reverts.remove(&f.taker);
                }
                OutputEvent::Checkpointed { checkpoint } => {
                    self.own_effect(&mut body_outcomes, ev.ts.0)?;
                    ensure!(due.is_empty());
                    ensure_eq!(ts, ev.ts.0);
                    self.close_taker(&mut taker)?;
                    ensure_eq!(ev.body, InputBody::Checkpoint);
                    bump(&mut self.cov.checkpoints);
                    ensure_eq!(checkpoint, self.next_checkpoint);
                    self.next_checkpoint = checkpoint.checked_add(1).need("checkpoint overflow")?;
                }
                OutputEvent::Rematched { .. } => {
                    fail!("Rematched outside a maker-at-fault rollback")
                }
                OutputEvent::InputMalformed { .. } => {
                    fail!("InputMalformed from Engine::apply")
                }
            }
            if let OutputEvent::Cancelled { order, reason, .. } = rec.event {
                self.s.note_cancel(order, reason);
            }
        }
        self.close_taker(&mut taker)?;
        if body_outcomes == 0 {
            ensure_eq!(self.stale_next(ev.ts.0), None, "stale fill not reverted");
        }
        ensure!(
            expect.is_empty(),
            "missing records after a rollback: {expect:?}"
        );
        ensure!(
            due.is_empty(),
            "due delayed orders were not released: {due:?}"
        );
        self.s.prune_freed();
        // Every input has exactly one outcome of its own, except Tick.
        let want = usize::from(!matches!(ev.body, InputBody::Tick));
        ensure_eq!(
            body_outcomes,
            want,
            "input outcome count for {ev:?} ({} records)",
            out.len()
        );
        // An input whose only effect is a refusal changes no state.
        if out
            .iter()
            .all(|r| matches!(r.event, OutputEvent::Rejected { .. }))
        {
            return Ok(());
        }
        self.check_invariants()?;
        self.forget_closed_orders();
        Ok(())
    }

    /// Drops the ledger entry and reduce-only budget of every fully filled
    /// or cancelled order.
    fn forget_closed_orders(&mut self) {
        let s = &self.s;
        // A pending fill can still give lots back to its orders.
        let in_fills =
            |id: &OrderId| s.taker_fills.contains_key(id) || s.maker_fills.contains_key(id);
        let closed: Vec<OrderId> = s
            .ledger
            .iter()
            .filter(|(id, l)| {
                l.open() == 0
                    && !s.book.contains_key(id)
                    && !s.delayed.contains_key(id)
                    && !in_fills(id)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in closed {
            self.s.ledger.remove(&id);
            self.ro_start.remove(&id);
        }
    }

    fn close_taker(&mut self, taker: &mut Option<TakerCtx>) -> R {
        if let Some(ctx) = taker.take() {
            ensure!(!ctx.must_delay, "order was not delayed despite bump");
            // CancelBoth: a cancelled own maker must be followed by the
            // taker's own cancel, unless the taker is reduce-only or post-only.
            let ro = matches!(
                self.input(ctx.id)?.kind,
                OrderKind::ReduceOnlyIoc | OrderKind::PostOnly
            );
            ensure!(
                !ctx.stp_maker_cancelled
                    || ro
                    || self.cfg.self_trade != SelfTradePolicy::CancelBoth,
                "CancelBoth cancelled the own maker but not the taker"
            );
            if ctx.multi_level {
                bump(&mut self.cov.multi_level_sweeps);
            }
            // A taker's lots are all accounted for once it stops matching,
            // except a limit remainder that rested.
            let l = self.ledger(ctx.id)?;
            let resting = self.s.book.get(&ctx.id).map_or(0, |r| r.remaining);
            ensure_eq!(l.open(), resting, "{:?} has unaccounted lots", ctx.id);
            // A released order past its expiry must have been cancelled, not
            // matched.
            if self.input(ctx.id)?.expiry_ts.0 <= ctx.ts {
                ensure_eq!(l.filled, 0, "expired order traded");
            }
        }
        Ok(())
    }

    /// The oldest pending fill, if stale at `now` and undoing it fits.
    /// Counts one record of the input's own effect; before the first, every
    /// stale revert due at `now` must have been made.
    fn own_effect(&self, count: &mut usize, now: u64) -> R {
        if *count == 0 {
            ensure_eq!(self.stale_next(now), None, "stale fill not reverted");
        }
        *count = count.saturating_add(1);
        Ok(())
    }

    fn stale_next(&self, now: u64) -> Option<FillId> {
        let (id, f) = self.s.pending.first_key_value()?;
        let stale = f.ts.checked_add(STALE_NS).is_some_and(|due| due < now);
        (stale && self.undo_fits(&self.s.accounts, f)).then_some(*id)
    }

    /// Would undoing `f` keep both parties' balances in `accounts` in range?
    fn undo_fits(&self, accounts: &BTreeMap<AccountId, (i128, i128)>, f: &AFill) -> bool {
        let mut two: BTreeMap<AccountId, (i128, i128)> = [f.buyer, f.seller]
            .iter()
            .map(|a| (*a, accounts.get(a).copied().unwrap_or_default()))
            .collect();
        shift(&mut two, f, -1).is_some()
    }

    /// The pending fills of `fill`'s matching pass, by id. A pass makes
    /// consecutive fill ids.
    fn same_match(&self, fill: FillId) -> R<Vec<FillId>> {
        let f = *self
            .s
            .pending
            .get(&fill)
            .need("rollback of a fill not pending")?;
        Ok(self
            .s
            .pending
            .range(f.first..)
            .take_while(|(_, g)| g.first == f.first)
            .map(|(id, _)| *id)
            .collect())
    }

    /// Undoes a pending fill's balances and lots. Its lots go back to the
    /// taker if `gives_back`; the maker never gets them back.
    fn revert(&mut self, fill: FillId, gives_back: bool) -> R {
        let f = self
            .s
            .take_fill(fill)
            .need("revert of a fill not pending")?;
        shift(&mut self.s.accounts, &f, -1).need("revert overflows a balance")?;
        for (id, lost) in [(f.taker, !gives_back), (f.maker, true)] {
            let l = self
                .s
                .ledger
                .get_mut(&id)
                .need("revert of an order with no ledger")?;
            l.filled = l
                .filled
                .checked_sub(f.qty)
                .need("revert of lots never filled")?;
            if lost {
                l.lost = l.lost.checked_add(f.qty).need("lost overflow")?;
            }
        }
        Ok(())
    }

    fn add_cancelled(&mut self, order: OrderId, lots: u64) -> R {
        let l = self
            .s
            .ledger
            .get_mut(&order)
            .need("cancel of unaccepted order")?;
        l.cancelled = l.cancelled.checked_add(lots).need("cancel overflow")?;
        ensure!(l.within(), "{order:?} over-cancelled");
        Ok(())
    }

    /// Applies a maker-at-fault rollback of `fill` at `ts` and queues the
    /// records it must cause after its own.
    fn maker_fault(&mut self, fill: FillId, ts: u64, expect: &mut VecDeque<OutputEvent>) -> R {
        let f = *self
            .s
            .pending
            .get(&fill)
            .need("rollback of a fill not pending")?;
        let n = self
            .s
            .reverts
            .get(&f.taker)
            .map_or(1, |n| n.saturating_add(1));
        let ended = self.s.ended.contains(&f.taker);
        self.revert(fill, true)?;
        if let Some(m) = self.s.book.remove(&f.maker) {
            self.add_cancelled(f.maker, m.remaining)?;
            expect.push_back(OutputEvent::Cancelled {
                order: f.maker,
                remaining: Qty(m.remaining),
                reason: CancelReason::MakerAtFault,
            });
        }
        let taker_cancel = |remaining, reason| OutputEvent::Cancelled {
            order: f.taker,
            remaining: Qty(remaining),
            reason,
        };
        if ended {
            bump(&mut self.cov.taker_ended);
            self.add_cancelled(f.taker, f.qty)?;
            expect.push_back(taker_cancel(f.qty, CancelReason::TakerEnded));
            return Ok(());
        }
        if n >= self.cfg.max_reverts {
            bump(&mut self.cov.too_many_reverts);
            self.s.reverts.remove(&f.taker);
            self.add_cancelled(f.taker, f.qty)?;
            expect.push_back(taker_cancel(f.qty, CancelReason::TooManyReverts));
            if let Some(r) = self.s.book.remove(&f.taker) {
                self.add_cancelled(f.taker, r.remaining)?;
                expect.push_back(taker_cancel(r.remaining, CancelReason::TooManyReverts));
            }
            return Ok(());
        }
        self.s.reverts.insert(f.taker, n);
        let o = self.input(f.taker)?;
        let gone = if matches!(o.kind, OrderKind::Ioc | OrderKind::ReduceOnlyIoc) {
            Some(CancelReason::IocRemainder)
        } else if o.expiry_ts.0 <= ts {
            Some(CancelReason::Expired)
        } else {
            None
        };
        if let Some(reason) = gone {
            self.add_cancelled(f.taker, f.qty)?;
            expect.push_back(taker_cancel(f.qty, reason));
        } else {
            let rest = self.s.book.remove(&f.taker).map_or(0, |r| r.remaining);
            let qty = f.qty.checked_add(rest).need("rematch overflow")?;
            expect.push_back(OutputEvent::Rematched {
                order: f.taker,
                qty: Qty(qty),
            });
        }
        Ok(())
    }

    fn start_ro(&mut self, id: OrderId) -> R {
        let o = self.input(id)?;
        if o.kind == OrderKind::ReduceOnlyIoc {
            let start = reducible(o.side, self.s.position(o.account));
            self.ro_start.insert(id, start);
        }
        Ok(())
    }

    fn accepted(&mut self, seq: u64, order: OrderId) -> R {
        ensure_eq!(order, OrderId(seq), "order id = input seq");
        let o = self.input(order)?;
        ensure!(
            self.header.accounts.contains_key(&o.account),
            "unregistered account"
        );
        self.s.accounts.entry(o.account).or_default();
        let prev = self.s.ledger.insert(
            order,
            Ledger {
                orig: o.qty.0,
                ..Ledger::default()
            },
        );
        ensure!(prev.is_none(), "{order:?} accepted twice");
        Ok(())
    }

    fn rested(
        &mut self,
        order: OrderId,
        side: Side,
        price: u64,
        remaining: u64,
        priority: u64,
    ) -> R {
        bump(&mut self.cov.rested);
        let o = self.input(order)?;
        if o.kind == OrderKind::PostOnly {
            bump(&mut self.cov.post_only_rested);
        }
        ensure!(
            matches!(o.kind, OrderKind::Limit | OrderKind::PostOnly),
            "only limit and post-only orders rest (G-5)"
        );
        ensure_eq!(o.signer, Signer::Account, "a liquidator order rested");
        ensure_eq!((side, price), (o.side, o.price.0));
        ensure_eq!(remaining, self.ledger(order)?.open());
        ensure!(remaining > 0);
        ensure!(self.s.open_orders() < self.cfg.max_open_orders);
        ensure!(self.s.account_orders(o.account) < self.cfg.max_open_orders_per_account);
        // Priority on entry to the book, strictly increasing.
        ensure!(self.max_priority.is_none_or(|m| priority > m));
        self.max_priority = Some(priority);
        let prev = self.s.book.insert(
            order,
            Resting {
                account: o.account,
                side,
                price,
                remaining,
                priority,
                expiry: o.expiry_ts.0,
                coid: o.client_order_id,
            },
        );
        ensure!(prev.is_none(), "{order:?} rested twice");
        Ok(())
    }

    /// The lots the engine would trade next for `ctx`, and with whom.
    fn next_fill(&self, ctx: &TakerCtx) -> R<Option<(OrderId, Resting, u64)>> {
        let o = self.input(ctx.id)?;
        let Some((mid, m)) = self.s.best(o.side.opposite()) else {
            return Ok(None);
        };
        if !crosses(o.side, o.price.0, m.price) {
            return Ok(None);
        }
        if m.expiry <= ctx.ts {
            // The engine cancels it before anything else.
            return Ok(None);
        }
        let mut q = self.ledger(ctx.id)?.open().min(m.remaining);
        if o.kind == OrderKind::ReduceOnlyIoc {
            let start = self
                .ro_start
                .get(&ctx.id)
                .copied()
                .need("no reduce-only budget")?;
            let used = self.ledger(ctx.id)?.filled;
            q = q
                .min(reducible(o.side, self.s.position(o.account)))
                .min(start.saturating_sub(used));
        }
        Ok(Some((mid, m, q)))
    }

    fn trade(&mut self, first: FillId, t: Trade, ts: u64) -> R {
        bump(&mut self.cov.trades);
        ensure!(
            self.last_fill.is_none_or(|f| t.fill > f),
            "fill id {:?} not above the last one",
            t.fill
        );
        self.last_fill = Some(t.fill);
        ensure!(
            len64(self.s.pending.len()) < self.cfg.max_pending_fills,
            "a fill past the pending-fill cap"
        );
        ensure!(t.qty.0 >= 1);
        let taker = self.input(t.taker_order)?;
        ensure_ne!(
            taker.kind,
            OrderKind::PostOnly,
            "post-only order took liquidity"
        );
        ensure_eq!((taker.side, taker.account), (t.taker_side, t.taker_account));
        ensure!(
            !self.s.book.contains_key(&t.taker_order),
            "taker is resting"
        );
        ensure!(
            !self.s.delayed.contains_key(&t.taker_order),
            "taker is delayed"
        );

        // Price-time priority: the maker is the best order on its side.
        let (best_id, maker) = self
            .s
            .best(t.taker_side.opposite())
            .need("trade with an empty side")?;
        ensure_eq!(t.maker_order, best_id, "time/price priority violated");
        ensure_eq!(t.maker_account, maker.account);
        // Maker price, and the taker's limit is respected.
        ensure_eq!(t.price.0, maker.price, "trade not at maker price");
        ensure!(crosses(taker.side, taker.price.0, maker.price));
        ensure!(t.qty.0 <= maker.remaining);
        // Neither side is past its expiry.
        ensure!(maker.expiry > ts, "expired maker filled");
        ensure!(taker.expiry_ts.0 > ts, "expired taker filled");

        if t.taker_account == t.maker_account {
            ensure_eq!(self.cfg.self_trade, SelfTradePolicy::Allow);
            ensure_ne!(
                taker.kind,
                OrderKind::ReduceOnlyIoc,
                "reduce-only traded with its own account"
            );
        }
        // Reduce-only never grows or flips the position, and its total fills
        // never exceed the starting position.
        if taker.kind == OrderKind::ReduceOnlyIoc {
            bump(&mut self.cov.reduce_only_fills);
            let pos = self.s.position(t.taker_account);
            let q = t.qty.0;
            ensure!(
                reducible(taker.side, pos) >= q,
                "reduce-only {q} with position {pos}"
            );
            let start = self
                .ro_start
                .get(&t.taker_order)
                .copied()
                .need("no reduce-only budget")?;
            let filled = self
                .ledger(t.taker_order)?
                .filled
                .checked_add(q)
                .need("fill overflow")?;
            ensure!(
                filled <= start,
                "reduce-only filled {filled} > budget {start}"
            );
        }

        // No double fill: neither order fills beyond its original size.
        for id in [t.taker_order, t.maker_order] {
            let l = self
                .s
                .ledger
                .get_mut(&id)
                .need("fill of unaccepted order")?;
            l.filled = l.filled.checked_add(t.qty.0).need("fill overflow")?;
            ensure!(l.within(), "{id:?} overfilled");
        }
        let m = self
            .s
            .book
            .get_mut(&t.maker_order)
            .need("maker not resting")?;
        m.remaining = m.remaining.checked_sub(t.qty.0).need("maker overfilled")?;
        if m.remaining == 0 {
            self.s.book.remove(&t.maker_order);
        }

        let (buyer, seller) = match t.taker_side {
            Side::Buy => (t.taker_account, t.maker_account),
            Side::Sell => (t.maker_account, t.taker_account),
        };
        ensure!(self.s.accounts.contains_key(&buyer), "untracked buyer");
        ensure!(self.s.accounts.contains_key(&seller), "untracked seller");
        let f = AFill {
            first,
            ts,
            taker: t.taker_order,
            maker: t.maker_order,
            buyer,
            seller,
            price: t.price.0,
            qty: t.qty.0,
        };
        shift(&mut self.s.accounts, &f, 1).need("balance overflow")?;
        self.s.add_fill(t.fill, f);
        Ok(())
    }

    fn cancelled(
        &mut self,
        ev: &InputEvent,
        ctx: Option<TakerCtx>,
        order: OrderId,
        remaining: u64,
        reason: CancelReason,
    ) -> R {
        let o = self.input(order)?;
        let is_taker = ctx.is_some_and(|c| c.id == order);
        if is_taker {
            ensure_eq!(remaining, self.ledger(order)?.open());
        } else {
            // A resting or delayed order: all of its open lots go.
            let r = self.s.book.get(&order).map(|r| r.remaining);
            let d = self.s.delayed.get(&order).map(|w| w.qty);
            ensure_eq!(
                r.or(d),
                Some(remaining),
                "cancel of {order:?} with wrong lots"
            );
        }
        match reason {
            CancelReason::UserCancel => {
                // The cancel names the order by the account's own client
                // order id.
                ensure!(
                    matches!(ev.body, InputBody::Cancel(c, _)
                        if c.target_client_order_id == o.client_order_id
                            && c.account == o.account),
                    "user cancel without a matching Cancel input"
                );
                ensure_eq!(
                    o.signer,
                    Signer::Account,
                    "liquidation cancelled by the account"
                );
            }
            CancelReason::Expired => {
                let c = ctx.need("expiry cancel without a taker")?;
                if is_taker {
                    // Released past its expiry: cancelled whole, at once.
                    bump(&mut self.cov.expired_at_release);
                    ensure!(o.expiry_ts.0 <= c.ts);
                    ensure_eq!(self.ledger(order)?.filled, 0);
                } else {
                    // A maker reached by matching: the active taker's best
                    // crossing order, past its expiry.
                    bump(&mut self.cov.expired_makers);
                    let t = self.input(c.id)?;
                    let (best_id, best) = self.s.best(t.side.opposite()).need("no maker")?;
                    ensure_eq!(best_id, order, "expired a non-best order");
                    ensure!(crosses(t.side, t.price.0, best.price));
                    ensure!(best.expiry <= c.ts, "cancelled a live maker as expired");
                }
            }
            CancelReason::SelfTradeMaker => {
                // The best opposite order of the active taker, same account.
                let c = ctx.need("self-trade cancel without a taker")?;
                let t = self.input(c.id)?;
                let ro = t.kind == OrderKind::ReduceOnlyIoc;
                // Reduce-only and post-only takers cancel their own resting
                // order under every policy; others only under cancel-maker ones.
                match self.cfg.self_trade {
                    _ if ro => bump(&mut self.cov.reduce_only_own_maker_cancels),
                    _ if t.kind == OrderKind::PostOnly => {
                        bump(&mut self.cov.post_only_own_cancels);
                    }
                    SelfTradePolicy::CancelMaker | SelfTradePolicy::CancelBoth => {}
                    p => fail!("SelfTradeMaker under {p:?} for {:?}", t.kind),
                }
                let (best_id, best) = self.s.best(t.side.opposite()).need("no maker")?;
                ensure_eq!(best_id, order, "self-trade cancelled a non-best order");
                ensure_eq!(best.account, t.account);
                ensure!(crosses(t.side, t.price.0, best.price));
                // An expired maker is cancelled as Expired, not by self-trade
                // prevention.
                ensure!(best.expiry > c.ts, "self-trade cancel of an expired maker");
                // A reduce-only taker only cancels its own order if it could
                // still trade.
                if ro {
                    let (_, _, q) = self.next_fill(&c)?.need("no next fill")?;
                    ensure!(q > 0, "reduce-only that cannot trade cancelled own order");
                }
            }
            CancelReason::SelfTradeTaker => {
                ensure!(is_taker);
                bump(&mut self.cov.self_trade_taker_cancels);
                ensure!(matches!(
                    self.cfg.self_trade,
                    SelfTradePolicy::CancelTaker | SelfTradePolicy::CancelBoth
                ));
                // Reduce-only and post-only takers cancel their own makers
                // instead, under every policy.
                ensure!(
                    !matches!(o.kind, OrderKind::ReduceOnlyIoc | OrderKind::PostOnly),
                    "{:?} cancelled by STP",
                    o.kind
                );
                // Under CancelBoth the own maker must have just been cancelled
                // for this taker; under CancelTaker it must be the best crossing.
                if self.cfg.self_trade == SelfTradePolicy::CancelBoth {
                    ensure!(
                        ctx.is_some_and(|c| c.stp_maker_cancelled),
                        "CancelBoth cancelled the taker but kept the maker"
                    );
                }
                if self.cfg.self_trade == SelfTradePolicy::CancelTaker {
                    let (_, best) = self.s.best(o.side.opposite()).need("no maker")?;
                    ensure_eq!(best.account, o.account);
                    ensure!(crosses(o.side, o.price.0, best.price));
                    let now = ctx.need("self-trade cancel without a taker")?.ts;
                    ensure!(best.expiry > now, "self-trade against an expired maker");
                }
            }
            CancelReason::IocRemainder => {
                ensure!(is_taker);
                ensure!(matches!(o.kind, OrderKind::Ioc | OrderKind::ReduceOnlyIoc));
                // The IOC took all the liquidity it could.
                if let Some((_, best)) = self.s.best(o.side.opposite()) {
                    ensure!(
                        !crosses(o.side, o.price.0, best.price),
                        "IOC left liquidity"
                    );
                }
            }
            CancelReason::ReduceOnly => {
                ensure!(is_taker);
                bump(&mut self.cov.reduce_only_cancels);
                ensure_eq!(o.kind, OrderKind::ReduceOnlyIoc);
                // Crossing liquidity exists, but nothing more may reduce: no
                // position left, or the budget is used up.
                let c = ctx.need("ReduceOnly cancel without a taker")?;
                let (_, _, q) = self.next_fill(&c)?.need("ReduceOnly with nothing to hit")?;
                ensure_eq!(q, 0, "ReduceOnly cancel while {q} lots could still reduce");
            }
            CancelReason::BookFull => {
                ensure!(is_taker);
                bump(&mut self.cov.book_full);
                // With a bump, caps are checked before an order waits, so a
                // remainder always fits, unless a revert gave it back.
                let c = ctx.need("BookFull without a taker")?;
                ensure!(
                    self.cfg.speed_bump_ns == 0 || c.rematch,
                    "BookFull with a bump"
                );
                ensure_eq!(o.kind, OrderKind::Limit);
                ensure!(self.s.open_orders() >= self.cfg.max_open_orders);
                // Caps apply to the remainder, after matching.
                ensure!(
                    self.next_fill(&c)?.is_none(),
                    "BookFull while crossing liquidity is left"
                );
            }
            CancelReason::AccountFull => {
                ensure!(is_taker);
                bump(&mut self.cov.account_full);
                let c = ctx.need("AccountFull without a taker")?;
                ensure!(
                    self.cfg.speed_bump_ns == 0 || c.rematch,
                    "AccountFull with a bump"
                );
                ensure_eq!(o.kind, OrderKind::Limit);
                // The global cap is checked first (BookFull).
                ensure!(self.s.open_orders() < self.cfg.max_open_orders);
                ensure!(self.s.account_orders(o.account) >= self.cfg.max_open_orders_per_account);
                ensure!(
                    self.next_fill(&c)?.is_none(),
                    "AccountFull while crossing liquidity is left"
                );
            }
            CancelReason::Overflow => {
                ensure!(is_taker);
                bump(&mut self.cov.overflow_cancels);
                let c = ctx.need("Overflow cancel without a taker")?;
                let (_, m, q) = self.next_fill(&c)?.need("Overflow with nothing to hit")?;
                ensure!(
                    self.would_overflow(o, m, q)?,
                    "Overflow cancel without overflow"
                );
            }
            CancelReason::PendingFillsFull => {
                ensure!(is_taker);
                bump(&mut self.cov.pending_full);
                ensure!(len64(self.s.pending.len()) >= self.cfg.max_pending_fills);
                // It would have traded otherwise.
                let c = ctx.need("PendingFillsFull without a taker")?;
                let (_, _, q) = self
                    .next_fill(&c)?
                    .need("PendingFillsFull with nothing to hit")?;
                ensure!(q > 0, "PendingFillsFull with nothing that could trade");
            }
            CancelReason::ClientOrderIdTaken => {
                ensure!(is_taker);
                bump(&mut self.cov.id_taken);
                ensure!(matches!(o.kind, OrderKind::Limit | OrderKind::PostOnly));
                let other = self.s.live_by_coid(o.account, o.client_order_id);
                ensure!(other.is_some_and(|id| id != order), "id not taken");
                let c = ctx.need("ClientOrderIdTaken without a taker")?;
                ensure!(
                    self.next_fill(&c)?.is_none(),
                    "id taken with liquidity left"
                );
            }
            CancelReason::MakerAtFault
            | CancelReason::TooManyReverts
            | CancelReason::TakerEnded => {
                fail!("{reason:?} outside a maker-at-fault rollback")
            }
            CancelReason::CounterExhausted => {
                fail!("CounterExhausted needs 2^64 events")
            }
        }
        self.s.book.remove(&order);
        self.s.delayed.remove(&order);
        let l = self
            .s
            .ledger
            .get_mut(&order)
            .need("cancel of unaccepted order")?;
        l.cancelled = l.cancelled.checked_add(remaining).need("cancel overflow")?;
        ensure!(l.within(), "{order:?} over-cancelled");
        Ok(())
    }

    fn would_overflow(&self, taker: NewOrder, maker: Resting, qty: u64) -> R<bool> {
        if taker.account == maker.account {
            return Ok(false);
        }
        let Some(notional) = u128::from(maker.price)
            .checked_mul(u128::from(qty))
            .and_then(|n| i128::try_from(n).ok())
        else {
            return Ok(true);
        };
        let q = i128::from(qty);
        let (buyer, seller) = match taker.side {
            Side::Buy => (taker.account, maker.account),
            Side::Sell => (maker.account, taker.account),
        };
        let b = self
            .s
            .accounts
            .get(&buyer)
            .copied()
            .need("untracked account")?;
        let s = self
            .s
            .accounts
            .get(&seller)
            .copied()
            .need("untracked account")?;
        Ok(b.0.checked_add(q).is_none()
            || b.1.checked_sub(notional).is_none()
            || s.0.checked_sub(q).is_none()
            || s.1.checked_add(notional).is_none())
    }

    /// The first reason a new order must be refused for, or `None` if it
    /// must be accepted.
    fn order_refusal(&self, ts: u64, o: &NewOrder) -> Option<RejectReason> {
        let s = &self.s;
        let bump = self.cfg.speed_bump_ns;
        let caps = || {
            // An IOC is outside the per-account cap but under its own cap.
            let held = if o.kind == OrderKind::Ioc {
                s.account_iocs(o.account)
            } else {
                s.account_orders(o.account)
            };
            if s.open_orders() >= self.cfg.max_open_orders {
                Some(RejectReason::TooManyOpenOrders)
            } else if held >= self.cfg.max_open_orders_per_account {
                Some(RejectReason::TooManyAccountOrders)
            } else {
                None
            }
        };
        // An account's live orders have distinct client order ids.
        if o.signer == Signer::Account && s.live_by_coid(o.account, o.client_order_id).is_some() {
            Some(RejectReason::DuplicateClientOrderId)
        } else if o.kind == OrderKind::PostOnly {
            if s.crosses_others_live(o, ts) {
                Some(RejectReason::PostOnlyWouldCross)
            } else {
                caps()
            }
        } else if bump > 0 {
            if ts.checked_add(bump).is_none() {
                Some(RejectReason::TimestampOverflow)
            } else if o.kind == OrderKind::ReduceOnlyIoc {
                (s.reduce_only_waiting(o.account, o.signer) > 0)
                    .then_some(RejectReason::ReduceOnlyPending)
            } else {
                caps()
            }
        } else {
            None
        }
    }

    /// A reject that depends on state: the condition must really hold.
    fn stateful_reject(&mut self, ev: &InputEvent, reason: RejectReason) -> R {
        // The seen-set comes first, for orders and cancels.
        if let Some(want) = self.seen_verdict {
            ensure_eq!(reason, want, "wrong reject for {ev:?}");
            return Ok(());
        }
        if let InputBody::NewOrder(o, _) = ev.body {
            match reason {
                RejectReason::TooManyOpenOrders => bump(&mut self.cov.too_many_open_orders),
                RejectReason::TooManyAccountOrders if o.kind == OrderKind::Ioc => {
                    bump(&mut self.cov.ioc_cap_refusals);
                }
                RejectReason::TooManyAccountOrders => bump(&mut self.cov.too_many_account_orders),
                RejectReason::ReduceOnlyPending => bump(&mut self.cov.reduce_only_pending),
                RejectReason::PostOnlyWouldCross => bump(&mut self.cov.post_only_would_cross),
                RejectReason::DuplicateClientOrderId => {
                    bump(&mut self.cov.duplicate_client_order_id)
                }
                _ => {}
            }
            let want = self.order_refusal(ev.ts.0, &o);
            ensure_eq!(Some(reason), want, "wrong reject for {ev:?}");
            return Ok(());
        }
        let s = &self.s;
        let ok = match (reason, ev.body) {
            (RejectReason::UnknownOrder, InputBody::Cancel(c, _)) => {
                // A waiting liquidator order with that id is not a target.
                if s.live_liquidation(c.account, c.target_client_order_id) {
                    bump(&mut self.cov.liquidation_cancel_refused);
                }
                s.live_by_coid(c.account, c.target_client_order_id)
                    .is_none()
            }
            (RejectReason::FillNotPending, InputBody::Finalize { fill })
            | (RejectReason::FillNotPending, InputBody::Rollback { fill, .. }) => {
                bump(&mut self.cov.fill_not_pending);
                !s.pending.contains_key(&fill)
            }
            (RejectReason::BalanceOverflow, InputBody::Finalize { fill }) => {
                let f = s
                    .pending
                    .get(&fill)
                    .need("overflow of a fill not pending")?;
                let mut two: BTreeMap<AccountId, (i128, i128)> = [f.buyer, f.seller]
                    .iter()
                    .map(|a| (*a, s.settled.get(a).copied().unwrap_or_default()))
                    .collect();
                shift(&mut two, f, 1).is_none()
            }
            (RejectReason::BalanceOverflow, InputBody::Rollback { fill, at_fault }) => {
                let fills = match at_fault {
                    Fault::Maker => vec![fill],
                    Fault::Taker => self.same_match(fill)?,
                };
                // Some undo in turn leaves the range.
                let mut accounts = self.s.accounts.clone();
                let mut fits = true;
                for id in fills {
                    let f = self
                        .s
                        .pending
                        .get(&id)
                        .need("overflow of a fill not pending")?;
                    fits &= shift(&mut accounts, f, -1).is_some();
                }
                !fits
            }
            _ => false,
        };
        ensure!(ok, "unjustified reject {reason:?} for {ev:?}");
        Ok(())
    }

    fn check_invariants(&self) -> R {
        // Not crossed.
        if let (Some((_, b)), Some((_, a))) = (self.s.best(Side::Buy), self.s.best(Side::Sell)) {
            ensure!(
                b.price < a.price,
                "crossed book: bid {} ask {}",
                b.price,
                a.price
            );
        }
        // Quantity conserved per order.
        for (id, l) in &self.s.ledger {
            let resting = self.s.book.get(id).map_or(0, |r| r.remaining);
            let delayed = self.s.delayed.get(id).map_or(0, |w| w.qty);
            ensure_eq!(
                Some(l.orig),
                sum(&[l.filled, l.cancelled, l.lost, resting, delayed]),
                "{id:?} quantity not conserved: {l:?} resting {resting} delayed {delayed}"
            );
            if delayed > 0 {
                ensure!(
                    l.filled == 0 && l.cancelled == 0 && l.lost == 0,
                    "delayed order already traded"
                );
            }
        }
        // Live and settled positions and quote each sum to zero across
        // accounts, summed modulo 2^128 to avoid overflow.
        for (what, book) in [("live", &self.s.accounts), ("settled", &self.s.settled)] {
            let (p, q) = book.values().fold((0i128, 0i128), |(p, q), a| {
                (p.wrapping_add(a.0), q.wrapping_add(a.1))
            });
            ensure_eq!(
                (p, q),
                (0, 0),
                "{what} positions or quote do not net to zero"
            );
        }
        ensure!(len64(self.s.pending.len()) <= self.cfg.max_pending_fills);
        // Resource caps.
        ensure!(self.s.open_orders() <= self.cfg.max_open_orders);
        ensure!(self.s.accounts.len() <= self.header.accounts.len());
        // A client order id names at most one live order of its account.
        let mut ids = BTreeSet::new();
        let resting = self.s.book.values().map(|r| (r.account, r.coid));
        let waiting = self
            .s
            .delayed
            .values()
            .filter(|w| w.signer == Signer::Account)
            .map(|w| (w.account, w.coid));
        for id in resting.chain(waiting) {
            ensure!(ids.insert(id), "two live orders share {id:?}");
        }
        for a in self.s.accounts.keys() {
            ensure!(self.header.accounts.contains_key(a));
        }
        // Per account, in one pass: open orders, waiting reduce-only orders
        // of its own and of the liquidator, and waiting IOCs.
        let mut per: BTreeMap<AccountId, (u64, u64, u64, u64)> = BTreeMap::new();
        for r in self.s.book.values() {
            let c = per.entry(r.account).or_default();
            c.0 = c.0.saturating_add(1);
        }
        for w in self.s.delayed.values() {
            let c = per.entry(w.account).or_default();
            match (w.reduce_only, w.signer) {
                // A waiting IOC is outside the per-account cap.
                (false, _) if w.ioc => c.3 = c.3.saturating_add(1),
                (false, _) => c.0 = c.0.saturating_add(1),
                (true, Signer::Account) => c.1 = c.1.saturating_add(1),
                (true, Signer::Liquidator) => c.2 = c.2.saturating_add(1),
            }
        }
        for (a, (open, ro_own, ro_liq, iocs)) in &per {
            ensure!(self.header.accounts.contains_key(a), "unregistered {a:?}");
            ensure!(
                *open <= self.cfg.max_open_orders_per_account,
                "{a:?} over its open-order cap"
            );
            ensure!(
                *ro_own <= 1 && *ro_liq <= 1,
                "{a:?} has two waiting reduce-only orders"
            );
            ensure!(
                *iocs <= self.cfg.max_open_orders_per_account,
                "{a:?} over its IOC cap"
            );
        }
        Ok(())
    }

    /// The engine's state must equal the auditor's independent copy.
    fn check_state(&self, eng: &Engine) -> R {
        let st = eng.state();
        let book: BTreeMap<OrderId, Resting> = st
            .book
            .orders()
            .map(|(id, o)| {
                (
                    id,
                    Resting {
                        account: o.account,
                        side: o.side,
                        price: o.price.0,
                        remaining: o.remaining.0,
                        priority: o.priority,
                        expiry: o.expiry_ts.0,
                        coid: o.client_order_id,
                    },
                )
            })
            .collect();
        ensure_eq!(book, self.s.book, "engine book differs from audit");
        ensure!(st.derived_counts_match(), "engine cap counts drifted");
        let delayed: BTreeMap<OrderId, Waiting> = st
            .delayed
            .iter()
            .map(|(id, d)| {
                let w = Waiting {
                    qty: d.order.qty.0,
                    release_ts: d.release_ts.0,
                    account: d.order.account,
                    signer: d.order.signer,
                    reduce_only: d.order.kind == OrderKind::ReduceOnlyIoc,
                    ioc: d.order.kind == OrderKind::Ioc,
                    coid: d.order.client_order_id,
                };
                (*id, w)
            })
            .collect();
        ensure_eq!(delayed, self.s.delayed, "engine delayed orders differ");
        let accounts: BTreeMap<AccountId, (i128, i128)> = st
            .accounts
            .iter()
            .map(|(a, x)| (*a, (x.position, x.quote)))
            .collect();
        ensure_eq!(accounts, self.s.accounts, "engine accounts differ");
        for (a, x) in &st.accounts {
            let ours = self.s.settled.get(a).copied().unwrap_or_default();
            ensure_eq!((x.settled_position, x.settled_quote), ours, "settled {a:?}");
        }
        ensure!(self.s.settled.keys().all(|a| st.accounts.contains_key(a)));
        let mut fills = BTreeMap::new();
        for (id, p) in &st.pending {
            ensure_eq!(Some(p.taker), self.inputs.get(&p.taker_order).copied());
            let (buyer, seller) = match p.taker.side {
                Side::Buy => (p.taker.account, p.maker_account),
                Side::Sell => (p.maker_account, p.taker.account),
            };
            let f = AFill {
                first: p.first_fill,
                ts: p.matched_ts.0,
                taker: p.taker_order,
                maker: p.maker_order,
                buyer,
                seller,
                price: p.price.0,
                qty: p.qty.0,
            };
            fills.insert(*id, f);
        }
        ensure_eq!(fills, self.s.pending, "engine pending fills differ");
        ensure_eq!(*st.reverts, self.s.reverts, "engine revert counts differ");
        ensure_eq!(*st.ended, self.s.ended, "engine ended takers differ");
        ensure_eq!(eng.next_checkpoint(), self.next_checkpoint);
        // The replay seen-set: same ids and watermarks as ours, internally
        // consistent.
        let seen = eng.seen();
        ensure!(seen.consistent(), "engine seen-set inconsistent");
        let ids: BTreeMap<(AccountId, Stream, u64), (u64, u64)> = seen
            .entries()
            .map(|(k, t)| {
                (
                    (k.account, k.stream, k.client_order_id),
                    (t.quota_from.0, t.kept_from.0),
                )
            })
            .collect();
        let ours: BTreeMap<(AccountId, Stream, u64), (u64, u64)> = self
            .seen
            .iter()
            .map(|((a, s, c), t)| ((*a, s.engine(), *c), *t))
            .collect();
        ensure_eq!(ids, ours, "engine seen-set differs");
        for a in self.header.accounts.keys() {
            for st in [St::Own, St::Liq, St::Cancel] {
                ensure_eq!(
                    seen.watermark(*a, st.engine()).map(|t| t.0),
                    self.watermark
                        .get(&(*a, st))
                        .copied()
                        .filter(|w| *w >= self.prune_bound),
                    "engine watermark differs for {a:?} {st:?}"
                );
            }
        }
        Ok(())
    }
}

/// Auditor unit tests.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use vme_engine::auth::sign_order;
    use vme_engine::{test_keys, Price, Qty, Ts};

    #[test]
    fn a_forged_output_is_a_violation_not_a_panic() {
        let domain = Domain {
            deployment_id: 1,
            market_id: 1,
        };
        let config = Config {
            max_price: Price(1_000),
            max_qty: Qty(1_000),
            speed_bump_ns: 0,
            self_trade: SelfTradePolicy::CancelMaker,
            max_open_orders: 10,
            max_pending_fills: 1_000,
            max_reverts: 3,
            max_open_orders_per_account: 10,
            max_recent_orders_per_key: 10,
        };
        let header = test_keys::header(config, domain, &[1]).validate().unwrap();
        let o = NewOrder {
            account: AccountId(1),
            signer: Signer::Account,
            side: Side::Sell,
            kind: OrderKind::Limit,
            price: Price(100),
            qty: Qty(5),
            creation_ts: Ts(1),
            client_order_id: 1,
            expiry_ts: Ts(1_000_000_000),
        };
        let sig = sign_order(&test_keys::account(1), domain, &o);
        let ev = InputEvent {
            ts: Ts(1),
            body: InputBody::NewOrder(o, sig),
        };
        let mut eng = Engine::new(&header);
        let mut out = Vec::new();
        eng.apply(&ev, &mut out);
        // The real outputs pass.
        let mut honest = Auditor::new(header.header());
        assert_eq!(
            honest
                .observe(0, &ev, &out)
                .and_then(|()| honest.compare(0, &eng)),
            Ok(())
        );
        // The same order said to rest at another price does not.
        let forged: Vec<OutputRecord> = out
            .iter()
            .map(|r| match r.event {
                OutputEvent::Rested {
                    order,
                    side,
                    remaining,
                    priority,
                    ..
                } => OutputRecord {
                    event: OutputEvent::Rested {
                        order,
                        side,
                        price: Price(101),
                        remaining,
                        priority,
                    },
                    ..*r
                },
                _ => *r,
            })
            .collect();
        assert_ne!(forged, out, "the log must have rested the order");
        let v = Auditor::new(header.header())
            .observe(0, &ev, &forged)
            .unwrap_err();
        assert_eq!(v.input_seq, 0);
        assert!(!v.message.is_empty());
    }

    /// A post-only order cancels its own crossing orders and rests under
    /// every policy; cancelling the post-only order instead is a violation.
    #[test]
    fn a_post_only_cancelled_for_self_trade_is_a_violation() {
        let domain = Domain {
            deployment_id: 1,
            market_id: 1,
        };
        let config = Config {
            max_price: Price(1_000),
            max_qty: Qty(1_000),
            speed_bump_ns: 0,
            self_trade: SelfTradePolicy::CancelTaker,
            max_open_orders: 10,
            max_pending_fills: 1_000,
            max_reverts: 3,
            max_open_orders_per_account: 10,
            max_recent_orders_per_key: 10,
        };
        let header = test_keys::header(config, domain, &[1]).validate().unwrap();
        let order = |side, kind, coid, ts| {
            let o = NewOrder {
                account: AccountId(1),
                signer: Signer::Account,
                side,
                kind,
                price: Price(100),
                qty: Qty(5),
                creation_ts: Ts(ts),
                client_order_id: coid,
                expiry_ts: Ts(1_000_000_000),
            };
            let sig = sign_order(&test_keys::account(1), domain, &o);
            InputEvent {
                ts: Ts(ts),
                body: InputBody::NewOrder(o, sig),
            }
        };
        let sell = order(Side::Sell, OrderKind::Limit, 1, 1);
        let bid = order(Side::Buy, OrderKind::PostOnly, 2, 2);
        let mut eng = Engine::new(&header);
        let mut auditor = Auditor::new(header.header());
        let mut out = Vec::new();
        eng.apply(&sell, &mut out);
        auditor.observe(0, &sell, &out).unwrap();
        out.clear();
        eng.apply(&bid, &mut out);
        // Honest: the own sell is cancelled and the bid rests.
        let rested = out.iter().find_map(|r| match r.event {
            OutputEvent::Rested { order, .. } => Some(order),
            _ => None,
        });
        let bid_id = rested.expect("the post-only order must rest");
        let mut honest = auditor.clone();
        assert_eq!(honest.observe(1, &bid, &out), Ok(()));
        // Forged: everything before the maker's cancel, then the bid
        // cancelled as a self-trading taker, with the sell left resting.
        let cut = out
            .iter()
            .position(|r| matches!(r.event, OutputEvent::Cancelled { .. }))
            .expect("the own sell must be cancelled");
        let mut forged = out[..cut].to_vec();
        forged.push(OutputRecord {
            event: OutputEvent::Cancelled {
                order: bid_id,
                remaining: Qty(5),
                reason: CancelReason::SelfTradeTaker,
            },
            ..out[cut]
        });
        let v = auditor.observe(1, &bid, &forged).unwrap_err();
        assert!(v.message.contains("cancelled by STP"), "{}", v.message);
    }

    /// A prechecked verdict is used only for the event it was made for: a
    /// forged signature at that sequence number is checked again.
    #[test]
    fn prechecked_verdicts_apply_only_to_their_own_event() {
        let domain = Domain {
            deployment_id: 1,
            market_id: 1,
        };
        let config = Config {
            max_price: Price(1_000),
            max_qty: Qty(1_000),
            speed_bump_ns: 0,
            self_trade: SelfTradePolicy::CancelMaker,
            max_open_orders: 10,
            max_pending_fills: 1_000,
            max_reverts: 3,
            max_open_orders_per_account: 10,
            max_recent_orders_per_key: 10,
        };
        let header = test_keys::header(config, domain, &[1]).validate().unwrap();
        let o = NewOrder {
            account: AccountId(1),
            signer: Signer::Account,
            side: Side::Sell,
            kind: OrderKind::Limit,
            price: Price(100),
            qty: Qty(5),
            creation_ts: Ts(1),
            client_order_id: 1,
            expiry_ts: Ts(1_000_000_000),
        };
        let sig = sign_order(&test_keys::account(1), domain, &o);
        let honest = InputEvent {
            ts: Ts(1),
            body: InputBody::NewOrder(o, sig),
        };
        let mut bad = sig;
        bad.0[3] ^= 1;
        let forged = InputEvent {
            ts: Ts(1),
            body: InputBody::NewOrder(o, bad),
        };
        for (ev, pre, used) in [
            (honest, honest, 1),
            (forged, honest, 0),
            (forged, forged, 1),
        ] {
            let mut eng = Engine::new(&header);
            let mut out = Vec::new();
            eng.apply(&ev, &mut out);
            let mut auditor = Auditor::new(header.header());
            auditor.precheck(0, &[pre]);
            assert_eq!(
                auditor
                    .observe(0, &ev, &out)
                    .and_then(|()| auditor.compare(0, &eng)),
                Ok(())
            );
            assert_eq!(auditor.coverage().signatures_prechecked, used);
        }
    }
}
