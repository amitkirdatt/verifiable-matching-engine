//! The matching engine: a deterministic fold over input events. Bad input
//! produces a `Rejected` or `Cancelled` output event, never a panic.

use crate::auth::{Keys, ValidHeader};
use crate::book::RestingOrder;
use crate::codec::encode_input_log;
use crate::commit::genesis;
use crate::event::RevertReason;
use crate::event::{
    CancelOrder, CancelReason, InputBody, InputEvent, NewOrder, OutputEvent, OutputRecord,
    RejectReason, Trade,
};
use crate::leaf::{prove_in, EngineLeaf, Leaf, LeafKey, Proof};
use crate::merkle::{Hash, Tree};
use crate::seen::{Seen, SeenKey, Stream};
use crate::state::{len_u64, slot, DelayedOrder, Ledger, PendingFill, Slot, State};

use crate::types::{
    AccountId, Config, Fault, FillId, OrderId, OrderKind, Price, Qty, SelfTradePolicy, Side,
    Signer, Ts, STALE_FILL_NS,
};
/// The engine. Feed it input events with [`Engine::apply`].
#[derive(Clone, Debug)]
pub struct Engine {
    config: Config,
    keys: Keys,
    /// The chain genesis of the header this engine was built from.
    header_id: Hash,
    /// Replay protection; a rollback leaves it as it is.
    seen: Seen,
    state: State,
    next_input_seq: u64,
    next_priority: u64,
    next_fill: u64,
    next_checkpoint: u64,
    last_ts: Ts,
    /// The Merkle tree as of the last `root`.
    tree: Tree<LeafKey>,
}

/// An input event and the verdict of its stateless checks (ranges,
/// registry, signer, expiry, window, signature), made by [`Engine::check`].
#[derive(Clone, Debug)]
pub struct Checked<'a> {
    ev: &'a InputEvent,
    verdict: Option<RejectReason>,
    header_id: Hash,
}

impl<'a> Checked<'a> {
    /// The checked event.
    #[must_use]
    pub fn event(&self) -> &'a InputEvent {
        self.ev
    }
}

/// The order being matched.
#[derive(Clone, Copy)]
struct Taker {
    id: OrderId,
    order: NewOrder,
    remaining: Qty,
}

/// Returns the counter's value and advances it, or `None` if exhausted.
fn take_next(counter: &mut u64) -> Option<u64> {
    let v = *counter;
    *counter = v.checked_add(1)?;
    Some(v)
}

/// Does a taker on `side` with limit `limit` trade with a maker at `maker`?
fn crosses(side: Side, limit: Price, maker: Price) -> bool {
    match side {
        Side::Buy => maker <= limit,
        Side::Sell => maker >= limit,
    }
}

impl Engine {
    /// Creates an engine with an empty book. The header was checked when it
    /// became a `ValidHeader`.
    #[must_use]
    pub fn new(header: &ValidHeader) -> Self {
        Engine {
            config: header.header().config,
            keys: header.keys().clone(),
            header_id: genesis(&encode_input_log(header, &[])),
            seen: Seen::default(),
            state: State::default(),
            next_input_seq: 0,
            next_priority: 0,
            next_fill: 0,
            next_checkpoint: 0,
            last_ts: Ts(0),
            tree: Tree::default(),
        }
    }

    /// The replay seen-set.
    #[must_use]
    pub fn seen(&self) -> &Seen {
        &self.seen
    }

    /// Current book, delayed orders, accounts, pending fills and revert counts.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The sequence number the next input event will get (the number of
    /// inputs applied so far).
    #[must_use]
    pub fn next_input_seq(&self) -> u64 {
        self.next_input_seq
    }

    /// Timestamp of the last accepted input event.
    #[must_use]
    pub fn last_ts(&self) -> Ts {
        self.last_ts
    }

    /// The number the next checkpoint will get.
    #[must_use]
    pub fn next_checkpoint(&self) -> u64 {
        self.next_checkpoint
    }

    /// The id the next fill will get.
    #[must_use]
    pub fn next_fill(&self) -> u64 {
        self.next_fill
    }

    /// Fills neither finalized nor rolled back, oldest first.
    pub fn pending_fills(&self) -> impl Iterator<Item = FillId> + '_ {
        self.state.pending.keys().copied()
    }

    /// Calls `f` with every leaf of the engine's Merkle tree, in key order:
    /// the engine leaf, the state's leaves, then the seen-set's.
    pub fn for_each_leaf(&self, mut f: impl FnMut(Leaf)) {
        let Engine {
            config: _,
            keys: _,
            header_id: _,
            seen,
            state,
            next_input_seq,
            next_priority,
            next_fill,
            next_checkpoint,
            last_ts,
            tree: _,
        } = self;
        f(Leaf::Engine(EngineLeaf {
            next_input_seq: *next_input_seq,
            next_priority: *next_priority,
            next_fill: *next_fill,
            next_checkpoint: *next_checkpoint,
            last_ts: *last_ts,
        }));
        state.for_each_leaf(&mut f);
        for (key, times) in seen.entries() {
            f(Leaf::Seen(key, times));
        }
        for ((account, stream), ts) in seen.watermarks() {
            f(Leaf::Watermark(account, stream, ts));
        }
    }

    fn engine_leaf(&self) -> Leaf {
        Leaf::Engine(EngineLeaf {
            next_input_seq: self.next_input_seq,
            next_priority: self.next_priority,
            next_fill: self.next_fill,
            next_checkpoint: self.next_checkpoint,
            last_ts: self.last_ts,
        })
    }

    /// The engine's leaf with this key, if there is one.
    #[must_use]
    pub(crate) fn leaf(&self, key: LeafKey) -> Option<Leaf> {
        match key {
            LeafKey::Engine => Some(self.engine_leaf()),
            LeafKey::Seen(_) | LeafKey::Watermark(..) => self.seen.leaf(key),
            _ => self.state.leaf(key),
        }
    }

    /// Brings the tree up to date by rehashing the paths of the leaves
    /// changed since the last call, then gives its root and leaf count.
    /// Rebuilds it from every leaf if too many changes went unrecorded.
    pub(crate) fn root(&mut self) -> (Hash, u64) {
        let mut changed = vec![LeafKey::Engine];
        let state_kept = self.state.take_changed(&mut changed);
        let seen_kept = self.seen.take_changed(&mut changed);
        if state_kept && seen_kept {
            for key in changed {
                let leaf = self.leaf(key).map(|l| (key, l.hash()));
                self.tree.set(key.path(), leaf);
            }
        } else {
            let mut tree = Tree::default();
            self.for_each_leaf(|l| tree.set(l.key().path(), Some((l.key(), l.hash()))));
            self.tree = tree;
        }
        (self.tree.root(), self.tree.len())
    }

    /// The proof for `key` in the tree as of the last [`Engine::root`].
    /// `None` if an input came since.
    #[must_use]
    pub fn prove(&self, key: LeafKey) -> Option<Proof> {
        if !self
            .tree
            .holds(&LeafKey::Engine.path(), &self.engine_leaf().hash())
        {
            return None;
        }
        let proof = prove_in(&self.tree, key, |k| self.leaf(k))?;
        proof.check(&self.tree.root()).is_some().then_some(proof)
    }

    /// Applies one input event and appends what happened to `out`.
    pub fn apply(&mut self, ev: &InputEvent, out: &mut Vec<OutputRecord>) {
        let checked = self.check(ev);
        self.apply_checked(&checked, out);
    }

    /// Runs the checks that need no state on `ev`. The verdict holds for
    /// every engine built from the same header.
    #[must_use]
    pub fn check<'a>(&self, ev: &'a InputEvent) -> Checked<'a> {
        Checked {
            ev,
            verdict: self.stateless_check(ev.ts, &ev.body),
            header_id: self.header_id,
        }
    }

    /// Applies a checked event, as [`Engine::apply`] would apply it. A
    /// `Checked` from an engine with another header is checked again.
    pub fn apply_checked(&mut self, checked: &Checked<'_>, out: &mut Vec<OutputRecord>) {
        let ev = checked.ev;
        let seq = self.next_input_seq;
        let ts = ev.ts;
        let reject = |out: &mut Vec<OutputRecord>, reason| {
            push(out, seq, ts, OutputEvent::Rejected { reason });
        };
        let Some(next) = seq.checked_add(1) else {
            return reject(out, RejectReason::CounterExhausted);
        };
        self.next_input_seq = next;
        if ts < self.last_ts {
            return reject(out, RejectReason::TimestampDecreased);
        }
        // Checks that need no state run before time advances, so an input
        // they reject changes nothing, not even the clock.
        let verdict = if checked.header_id == self.header_id {
            checked.verdict
        } else {
            self.stateless_check(ts, &ev.body)
        };
        if let Some(reason) = verdict {
            return reject(out, reason);
        }
        self.last_ts = ts;
        let from = out.len();
        self.release_due(seq, ts, out);
        self.revert_stale(seq, ts, out);
        self.mark_ended(out.get(from..).unwrap_or_default());
        // A signed input that passed the signature and window checks is
        // recorded even if a later check refuses it.
        let seen = match ev.body {
            InputBody::NewOrder(o, _) => Some((
                o.account,
                Stream::of_order(o.signer),
                o.client_order_id,
                o.creation_ts,
            )),
            InputBody::Cancel(c, _) => {
                Some((c.account, Stream::Cancels, c.client_order_id, c.creation_ts))
            }
            _ => None,
        };
        if let Some((account, stream, client_order_id, created)) = seen {
            self.seen.prune(ts);
            let key = SeenKey {
                account,
                stream,
                client_order_id,
            };
            let quota = self.config.max_recent_orders_per_key;
            if let Err(reason) = self.seen.record(key, created, ts, quota) {
                return reject(out, reason);
            }
        }
        let from = out.len();
        match ev.body {
            InputBody::NewOrder(o, _) => self.new_order(seq, ts, o, out),
            InputBody::Cancel(c, _) => self.cancel(seq, ts, c, out),
            InputBody::Tick => {}
            InputBody::Checkpoint => self.checkpoint(seq, ts, out),
            InputBody::Finalize { fill } => self.finalize(seq, ts, fill, out),
            InputBody::Rollback { fill, at_fault } => self.rollback(seq, ts, fill, at_fault, out),
        }
        self.mark_ended(out.get(from..).unwrap_or_default());
    }

    /// Marks as ended each order in `records` cancelled while it has pending
    /// taker fills and nothing resting, unless only an IOC remainder.
    fn mark_ended(&mut self, records: &[OutputRecord]) {
        for r in records {
            if let OutputEvent::Cancelled { order, reason, .. } = r.event {
                if reason != CancelReason::IocRemainder
                    && self.state.has_taker_fills(order)
                    && self.state.book.order(order).is_none()
                {
                    self.state.reverts.remove(&order);
                    self.state.ended.insert(order);
                }
            }
        }
    }

    /// Reverts fills pending more than `STALE_FILL_NS` at `now`, oldest
    /// first; a revert that would overflow stops the sweep.
    fn revert_stale(&mut self, seq: u64, now: Ts, out: &mut Vec<OutputRecord>) {
        while let Some((&fill, &p)) = self.state.pending.first_key_value() {
            let stale = p
                .matched_ts
                .0
                .checked_add(STALE_FILL_NS)
                .is_some_and(|due| due < now.0);
            if !stale || self.state.transfer(&p, Ledger::Live, true).is_none() {
                break;
            }
            self.state.remove_pending(fill);
            let reason = RevertReason::Stale;
            push(out, seq, now, OutputEvent::FillRolledBack { fill, reason });
        }
    }

    /// Releases every delayed order due by `now`, oldest first, at its
    /// `release_ts`, after the stale reverts due by then.
    fn release_due(&mut self, seq: u64, now: Ts, out: &mut Vec<OutputRecord>) {
        while let Some((&id, &d)) = self.state.delayed.first_key_value() {
            if d.release_ts > now {
                break;
            }
            self.state.remove_waiting(id);
            let at = d.release_ts;
            self.revert_stale(seq, at, out);
            push(out, seq, at, OutputEvent::Released { order: id });
            if d.order.expiry_ts <= at {
                let event = OutputEvent::Cancelled {
                    order: id,
                    remaining: d.order.qty,
                    reason: CancelReason::Expired,
                };
                push(out, seq, at, event);
                continue;
            }
            let taker = Taker {
                id,
                order: d.order,
                remaining: d.order.qty,
            };
            self.match_taker(seq, at, taker, out);
        }
    }

    /// Checks that depend only on the event, its time and the header.
    fn stateless_check(&self, ts: Ts, body: &InputBody) -> Option<RejectReason> {
        match body {
            InputBody::NewOrder(o, sig) => {
                if o.price.0 == 0 || o.price > self.config.max_price {
                    return Some(RejectReason::PriceOutOfRange);
                }
                if o.qty.0 == 0 || o.qty > self.config.max_qty {
                    return Some(RejectReason::QtyOutOfRange);
                }
                self.keys.check_order(ts, o, sig)
            }
            InputBody::Cancel(c, sig) => self.keys.check_cancel(ts, c, sig),
            _ => None,
        }
    }

    fn new_order(&mut self, seq: u64, ts: Ts, o: NewOrder, out: &mut Vec<OutputRecord>) {
        let reject = |out: &mut Vec<OutputRecord>, reason| {
            push(out, seq, ts, OutputEvent::Rejected { reason });
        };
        let id = OrderId(seq);
        let bump = self.config.speed_bump_ns;
        // An account's live orders must have distinct client order ids.
        // Liquidator orders are not checked.
        let duplicate = o.signer == Signer::Account
            && self
                .state
                .live_order(o.account, o.client_order_id)
                .is_some();
        if duplicate {
            return reject(out, RejectReason::DuplicateClientOrderId);
        }
        // Every refusal comes before `Accepted`. A post-only order is refused
        // if it crosses another account's live maker; otherwise it rests at once.
        let post_only = o.kind == OrderKind::PostOnly;
        if post_only {
            let crosses_book = self
                .state
                .book
                .side_orders(o.side.opposite())
                .take_while(|(_, m)| crosses(o.side, o.price, m.price))
                .any(|(_, m)| m.expiry_ts > ts && m.account != o.account);
            if crosses_book {
                return reject(out, RejectReason::PostOnlyWouldCross);
            }
            if let Some(reason) = self.waiting_refusal(&o) {
                return reject(out, reason);
            }
        }
        let release = if bump > 0 && !post_only {
            let Some(release) = ts.0.checked_add(bump) else {
                return reject(out, RejectReason::TimestampOverflow);
            };
            if let Some(reason) = self.waiting_refusal(&o) {
                return reject(out, reason);
            }
            Some(Ts(release))
        } else {
            None
        };
        // An account is tracked from its first accepted order.
        self.state.accounts.get_or_default(o.account);
        push(out, seq, ts, OutputEvent::Accepted { order: id });
        if let Some(release_ts) = release {
            self.state.add_waiting(
                id,
                DelayedOrder {
                    order: o,
                    release_ts,
                },
            );
            let event = OutputEvent::Delayed {
                order: id,
                release_ts,
            };
            return push(out, seq, ts, event);
        }
        let taker = Taker {
            id,
            order: o,
            remaining: o.qty,
        };
        self.match_taker(seq, ts, taker, out);
    }

    /// Matches a taker by price, then time priority, at the maker's price.
    /// A limit remainder rests; an IOC remainder is cancelled.
    fn match_taker(&mut self, seq: u64, ts: Ts, mut t: Taker, out: &mut Vec<OutputRecord>) {
        let first_fill = FillId(self.next_fill);
        let side = t.order.side;
        let reduce_only = t.order.kind == OrderKind::ReduceOnlyIoc;
        // Each iteration removes a maker, completes the taker or zeroes a
        // reduce-only position, so the loop runs at most book size + 1 times.
        while t.remaining.0 > 0 {
            let Some((maker_id, maker)) = self.state.book.best(side.opposite()) else {
                break;
            };
            if !crosses(side, t.order.price, maker.price) {
                break;
            }
            // An expired maker is cancelled when matching reaches it.
            if maker.expiry_ts <= ts {
                self.state.book.remove(maker_id);
                let event = OutputEvent::Cancelled {
                    order: maker_id,
                    remaining: maker.remaining,
                    reason: CancelReason::Expired,
                };
                push(out, seq, ts, event);
                continue;
            }
            // Reduce-only is checked before self-trade prevention, so an
            // order that cannot trade never cancels its own resting orders.
            let mut qty = t.remaining.min(maker.remaining);
            if reduce_only {
                let allowed = self.reducible(t.order.account, side);
                if allowed == 0 {
                    return cancel_rest(out, seq, ts, &t, CancelReason::ReduceOnly);
                }
                qty = qty.min(Qty(allowed));
            }
            // A zero-lot fill would loop forever; no input reaches this.
            if qty.0 == 0 {
                debug_assert!(false, "zero-lot fill for {:?}", t.id);
                return cancel_rest(out, seq, ts, &t, CancelReason::ReduceOnly);
            }
            if maker.account == t.order.account {
                // Reduce-only and post-only takers cancel their own makers
                // under every policy.
                let policy = if reduce_only || t.order.kind == OrderKind::PostOnly {
                    SelfTradePolicy::CancelMaker
                } else {
                    self.config.self_trade
                };
                if matches!(
                    policy,
                    SelfTradePolicy::CancelMaker | SelfTradePolicy::CancelBoth
                ) {
                    self.state.book.remove(maker_id);
                    push(
                        out,
                        seq,
                        ts,
                        OutputEvent::Cancelled {
                            order: maker_id,
                            remaining: maker.remaining,
                            reason: CancelReason::SelfTradeMaker,
                        },
                    );
                }
                match policy {
                    SelfTradePolicy::Allow => {}
                    SelfTradePolicy::CancelMaker => continue,
                    SelfTradePolicy::CancelTaker | SelfTradePolicy::CancelBoth => {
                        return cancel_rest(out, seq, ts, &t, CancelReason::SelfTradeTaker);
                    }
                }
            }
            if len_u64(self.state.pending.len()) >= self.config.max_pending_fills {
                return cancel_rest(out, seq, ts, &t, CancelReason::PendingFillsFull);
            }
            let pending = PendingFill {
                first_fill,
                matched_ts: ts,
                maker_order: maker_id,
                maker_account: maker.account,
                taker_order: t.id,
                taker: t.order,
                price: maker.price,
                qty,
            };
            let Some(fill) = take_next(&mut self.next_fill) else {
                return cancel_rest(out, seq, ts, &t, CancelReason::CounterExhausted);
            };
            if self.state.transfer(&pending, Ledger::Live, false).is_none() {
                return cancel_rest(out, seq, ts, &t, CancelReason::Overflow);
            }
            self.state.add_pending(FillId(fill), pending);
            self.state.book.fill(maker_id, qty);
            // `qty <= t.remaining` because it came from `min`.
            t.remaining = Qty(t.remaining.0.saturating_sub(qty.0));
            push(
                out,
                seq,
                ts,
                OutputEvent::Trade(Trade {
                    fill: FillId(fill),
                    taker_order: t.id,
                    maker_order: maker_id,
                    taker_account: t.order.account,
                    maker_account: maker.account,
                    taker_side: side,
                    price: maker.price,
                    qty,
                }),
            );
        }
        if t.remaining.0 == 0 {
            return;
        }
        if !matches!(t.order.kind, OrderKind::Limit | OrderKind::PostOnly) {
            return cancel_rest(out, seq, ts, &t, CancelReason::IocRemainder);
        }
        // Restored lots whose client order id another live order now has.
        let id_taken = t.order.signer == Signer::Account
            && self
                .state
                .live_order(t.order.account, t.order.client_order_id)
                .is_some();
        if id_taken {
            return cancel_rest(out, seq, ts, &t, CancelReason::ClientOrderIdTaken);
        }
        if self.open_orders_full() {
            return cancel_rest(out, seq, ts, &t, CancelReason::BookFull);
        }
        if self.account_orders_full(t.order.account) {
            return cancel_rest(out, seq, ts, &t, CancelReason::AccountFull);
        }
        let Some(priority) = take_next(&mut self.next_priority) else {
            return cancel_rest(out, seq, ts, &t, CancelReason::CounterExhausted);
        };
        self.state.book.insert(
            t.id,
            RestingOrder {
                account: t.order.account,
                side,
                price: t.order.price,
                remaining: t.remaining,
                priority,
                expiry_ts: t.order.expiry_ts,
                client_order_id: t.order.client_order_id,
            },
        );
        push(
            out,
            seq,
            ts,
            OutputEvent::Rested {
                order: t.id,
                side,
                price: t.order.price,
                remaining: t.remaining,
                priority,
            },
        );
    }

    /// Why a new order may not start waiting out the bump (or, if post-only,
    /// rest), if it may not.
    fn waiting_refusal(&self, o: &NewOrder) -> Option<RejectReason> {
        let account_full = match slot(o.kind) {
            Slot::ReduceOnly => {
                let pending = self.state.reduce_only_waiting(o.account, o.signer);
                return pending.then_some(RejectReason::ReduceOnlyPending);
            }
            Slot::Account => self.account_orders_full(o.account),
            Slot::Ioc => self.account_iocs_full(o.account),
        };
        if self.open_orders_full() {
            return Some(RejectReason::TooManyOpenOrders);
        }
        account_full.then_some(RejectReason::TooManyAccountOrders)
    }

    /// Are `max_open_orders` orders already resting or waiting, not counting
    /// waiting reduce-only orders?
    fn open_orders_full(&self) -> bool {
        self.state.capped_total() >= self.config.max_open_orders
    }

    /// Has `account` already `max_open_orders_per_account` orders?
    fn account_orders_full(&self, account: AccountId) -> bool {
        self.state.capped_for(account) >= self.config.max_open_orders_per_account
    }

    /// Has `account` already `max_open_orders_per_account` IOCs waiting?
    fn account_iocs_full(&self, account: AccountId) -> bool {
        let n = self.state.iocs_for(account);
        n >= self.config.max_open_orders_per_account
    }

    /// Lots a reduce-only order on `side` may still trade: the size of the
    /// opposite position, including Confirmed fills.
    fn reducible(&self, account: AccountId, side: Side) -> u64 {
        let pos = self.state.accounts.get(&account).map_or(0, |a| a.position);
        let reduces = match side {
            Side::Sell => pos > 0,
            Side::Buy => pos < 0,
        };
        if reduces {
            u64::try_from(pos.unsigned_abs()).unwrap_or(u64::MAX)
        } else {
            0
        }
    }

    /// A signed cancel, naming its target by the client order id the account
    /// signed. Waiting liquidator orders are never found.
    fn cancel(&mut self, seq: u64, ts: Ts, c: CancelOrder, out: &mut Vec<OutputRecord>) {
        let found = self.state.live_order(c.account, c.target_client_order_id);
        let remaining = found.and_then(|id| match self.state.book.remove(id) {
            Some(o) => Some(o.remaining),
            None => self.state.remove_waiting(id).map(|d| d.order.qty),
        });
        let event = match (found, remaining) {
            (Some(order), Some(remaining)) => OutputEvent::Cancelled {
                order,
                remaining,
                reason: CancelReason::UserCancel,
            },
            _ => OutputEvent::Rejected {
                reason: RejectReason::UnknownOrder,
            },
        };
        push(out, seq, ts, event);
    }

    /// Numbers a checkpoint.
    fn checkpoint(&mut self, seq: u64, ts: Ts, out: &mut Vec<OutputRecord>) {
        let event = match take_next(&mut self.next_checkpoint) {
            Some(checkpoint) => OutputEvent::Checkpointed { checkpoint },
            None => OutputEvent::Rejected {
                reason: RejectReason::CounterExhausted,
            },
        };
        push(out, seq, ts, event);
    }

    /// Finalizes a pending fill: it moves into both parties' settled
    /// balances.
    fn finalize(&mut self, seq: u64, ts: Ts, fill: FillId, out: &mut Vec<OutputRecord>) {
        let event = match self.state.pending.get(&fill).copied() {
            None => OutputEvent::Rejected {
                reason: RejectReason::FillNotPending,
            },
            Some(p) => match self.state.transfer(&p, Ledger::Settled, false) {
                None => OutputEvent::Rejected {
                    reason: RejectReason::BalanceOverflow,
                },
                Some(()) => {
                    self.state.remove_pending(fill);
                    self.state.reverts.remove(&p.taker_order);
                    OutputEvent::FillFinalized { fill }
                }
            },
        };
        push(out, seq, ts, event);
    }

    /// Rolls back a pending fill: with the taker at fault, its whole match.
    fn rollback(
        &mut self,
        seq: u64,
        ts: Ts,
        fill: FillId,
        at_fault: Fault,
        out: &mut Vec<OutputRecord>,
    ) {
        let reject = |out: &mut Vec<OutputRecord>, reason| {
            push(out, seq, ts, OutputEvent::Rejected { reason });
        };
        let Some(p) = self.state.pending.get(&fill).copied() else {
            return reject(out, RejectReason::FillNotPending);
        };
        let fills = match at_fault {
            Fault::Maker => vec![(fill, p)],
            Fault::Taker => self.same_match(&p),
        };
        for (i, (_, q)) in fills.iter().enumerate() {
            if self.state.transfer(q, Ledger::Live, true).is_none() {
                for (_, done) in fills.iter().take(i) {
                    let _ = self.state.transfer(done, Ledger::Live, false);
                }
                return reject(out, RejectReason::BalanceOverflow);
            }
        }
        if at_fault == Fault::Taker {
            for (f, _) in fills {
                self.state.remove_pending(f);
                let reason = RevertReason::TakerAtFault;
                push(
                    out,
                    seq,
                    ts,
                    OutputEvent::FillRolledBack { fill: f, reason },
                );
            }
            return;
        }
        let reverts = self
            .state
            .reverts
            .get(&p.taker_order)
            .map_or(1, |n| n.saturating_add(1));
        let ended = self.state.ended.contains(&p.taker_order);
        self.state.remove_pending(fill);
        let reason = RevertReason::MakerAtFault;
        push(out, seq, ts, OutputEvent::FillRolledBack { fill, reason });
        if let Some(m) = self.state.book.remove(p.maker_order) {
            let event = OutputEvent::Cancelled {
                order: p.maker_order,
                remaining: m.remaining,
                reason: CancelReason::MakerAtFault,
            };
            push(out, seq, ts, event);
        }
        if ended {
            let event = OutputEvent::Cancelled {
                order: p.taker_order,
                remaining: p.qty,
                reason: CancelReason::TakerEnded,
            };
            push(out, seq, ts, event);
        } else {
            self.give_back(seq, ts, &p, reverts, out);
        }
    }

    /// The pending fills of `p`'s match, in id order. A matching pass makes
    /// consecutive ids, so no other pending fill lies between them.
    fn same_match(&self, p: &PendingFill) -> Vec<(FillId, PendingFill)> {
        self.state
            .pending
            .range(p.first_fill..)
            .take_while(|(_, q)| q.first_fill == p.first_fill)
            .map(|(f, q)| (*f, *q))
            .collect()
    }

    /// Gives a maker-at-fault fill's lots back to its taker, which has now
    /// had `reverts` reverts in a row.
    fn give_back(
        &mut self,
        seq: u64,
        ts: Ts,
        p: &PendingFill,
        reverts: u64,
        out: &mut Vec<OutputRecord>,
    ) {
        let id = p.taker_order;
        let cancel = |out: &mut Vec<OutputRecord>, remaining, reason| {
            let event = OutputEvent::Cancelled {
                order: id,
                remaining,
                reason,
            };
            push(out, seq, ts, event);
        };

        if reverts >= self.config.max_reverts {
            self.state.reverts.remove(&id);
            cancel(out, p.qty, CancelReason::TooManyReverts);
            if let Some(rest) = self.state.book.remove(id) {
                cancel(out, rest.remaining, CancelReason::TooManyReverts);
            }
            return;
        }
        self.state.reverts.insert(id, reverts);
        if p.taker.kind != OrderKind::Limit {
            cancel(out, p.qty, CancelReason::IocRemainder);
        } else if p.taker.expiry_ts <= ts {
            cancel(out, p.qty, CancelReason::Expired);
        } else {
            let rest = self.state.book.remove(id).map_or(0, |o| o.remaining.0);
            let qty = Qty(p.qty.0.saturating_add(rest));
            push(out, seq, ts, OutputEvent::Rematched { order: id, qty });
            let taker = Taker {
                id,
                order: p.taker,
                remaining: qty,
            };
            self.match_taker(seq, ts, taker, out);
        }
        self.state.prune_reverts(id);
    }
}

fn push(out: &mut Vec<OutputRecord>, input_seq: u64, ts: Ts, event: OutputEvent) {
    out.push(OutputRecord {
        input_seq,
        ts,
        event,
    });
}

fn cancel_rest(out: &mut Vec<OutputRecord>, seq: u64, ts: Ts, t: &Taker, reason: CancelReason) {
    push(
        out,
        seq,
        ts,
        OutputEvent::Cancelled {
            order: t.id,
            remaining: t.remaining,
            reason,
        },
    );
}

/// Hand-worked scenarios, one per matching rule, with expected values
/// derived from the rule.
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use crate::test_util::{self as common, cancel, fills, new_order, trades, H};
    use crate::{
        AccountId, CancelReason, Engine, InputBody, OrderId, OrderKind, OutputEvent, Qty,
        RejectReason, RevertReason, SelfTradePolicy, Side,
    };
    use OrderKind::{Ioc, Limit, PostOnly, ReduceOnlyIoc};
    use Side::{Buy, Sell};

    fn rejected(events: &[OutputEvent]) -> Option<RejectReason> {
        match events {
            [OutputEvent::Rejected { reason }] => Some(*reason),
            _ => None,
        }
    }

    fn cancelled(events: &[OutputEvent], id: OrderId) -> Option<(u64, CancelReason)> {
        events.iter().find_map(|e| match e {
            OutputEvent::Cancelled {
                order,
                remaining,
                reason,
            } if *order == id => Some((remaining.0, *reason)),
            _ => None,
        })
    }

    // ------------------------------------------------------------ priority

    #[test]
    fn price_priority_then_fifo_and_maker_price() {
        let mut h = H::plain();
        let a1 = h.limit(1, 1, Sell, 101, 2);
        let a2 = h.limit(2, 2, Sell, 100, 2);
        let a3 = h.limit(3, 3, Sell, 100, 2);
        // Buy 5 @ 101: best price 100 first, a2 before a3 (FIFO), then a1 @ 101.
        // Every fill is at the maker's price, never the taker's 101.
        let (_, out) = h.order(4, 9, Buy, Limit, 101, 5);
        assert_eq!(fills(&out), vec![(a2, 100, 2), (a3, 100, 2), (a1, 101, 1)]);
        assert_eq!(h.resting(a1), Some(1));
        assert_eq!(h.position(9), 5);
        assert_eq!(h.quote(9), -(2 * 100 + 2 * 100 + 101));
        assert_eq!(h.position(1) + h.position(2) + h.position(3), -5);
    }

    #[test]
    fn partial_fill_rests_remainder_and_keeps_fifo() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 3);
        let (b2, out) = h.order(2, 2, Buy, Limit, 100, 5);
        assert_eq!(trades(&out).len(), 1);
        assert_eq!(h.resting(b2), Some(2));
        let b3 = h.limit(3, 3, Buy, 100, 1);
        // A seller hits the bid at 100: b2 rested first, so it trades first.
        let (_, out) = h.order(4, 4, Sell, Limit, 100, 2);
        assert_eq!(fills(&out), vec![(b2, 100, 2)]);
        assert_eq!(h.resting(b2), None);
        assert_eq!(h.resting(b3), Some(1));
    }

    #[test]
    fn limit_that_does_not_cross_rests_without_trading() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 101, 1);
        let (b, out) = h.order(2, 2, Buy, Limit, 100, 1);
        assert!(trades(&out).is_empty());
        assert_eq!(h.resting(b), Some(1));
    }

    // ------------------------------------------------------------ IOC

    #[test]
    fn ioc_remainder_is_cancelled_and_never_rests() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 1);
        let (id, out) = h.order(2, 2, Buy, Ioc, 100, 3);
        assert_eq!(trades(&out).len(), 1);
        assert_eq!(cancelled(&out, id), Some((2, CancelReason::IocRemainder)));
        assert_eq!(h.resting(id), None);
        assert_eq!(h.eng.state().book.best_price(Buy), None);
    }

    #[test]
    fn ioc_that_does_not_cross_is_cancelled_whole() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 101, 1);
        let (id, out) = h.order(2, 2, Buy, Ioc, 100, 3);
        assert!(trades(&out).is_empty());
        assert_eq!(cancelled(&out, id), Some((3, CancelReason::IocRemainder)));
    }

    // ------------------------------------------------------------ reduce-only

    #[test]
    fn reduce_only_without_position_trades_nothing() {
        let mut h = H::plain();
        h.limit(1, 2, Buy, 100, 5);
        let (id, out) = h.order(2, 1, Sell, ReduceOnlyIoc, 100, 1);
        assert!(trades(&out).is_empty());
        assert_eq!(cancelled(&out, id), Some((1, CancelReason::ReduceOnly)));
        assert_eq!(h.position(1), 0);
    }

    #[test]
    fn reduce_only_on_the_wrong_side_trades_nothing() {
        let mut h = H::plain();
        h.limit(1, 2, Sell, 100, 3);
        h.order(2, 1, Buy, Limit, 100, 3); // account 1 is long 3
        h.limit(3, 2, Sell, 100, 5);
        // Buying more would grow the long position, so nothing trades.
        let (id, out) = h.order(4, 1, Buy, ReduceOnlyIoc, 100, 1);
        assert!(trades(&out).is_empty());
        assert_eq!(cancelled(&out, id), Some((1, CancelReason::ReduceOnly)));
        assert_eq!(h.position(1), 3);
    }

    #[test]
    fn reduce_only_caps_at_position_across_levels_and_never_flips() {
        let mut h = H::plain();
        h.limit(1, 2, Sell, 100, 3);
        h.order(2, 1, Buy, Limit, 100, 3); // account 1 is long 3
        let b101 = h.limit(3, 3, Buy, 101, 2);
        let b100 = h.limit(4, 3, Buy, 100, 5);
        // Sell reduce-only 10: 2 @ 101, then only 1 @ 100 is left to reduce.
        let (id, out) = h.order(5, 1, Sell, ReduceOnlyIoc, 100, 10);
        assert_eq!(fills(&out), vec![(b101, 101, 2), (b100, 100, 1)]);
        assert_eq!(cancelled(&out, id), Some((7, CancelReason::ReduceOnly)));
        assert_eq!(h.position(1), 0);
    }

    // ------------------------------------------------------------ self-trade

    /// Account 1 rests 2 @ 100, then account 2 rests 2 @ 100. Account 1 then
    /// buys 3 @ 100, so its first match is against its own order.
    fn self_trade_case(
        policy: SelfTradePolicy,
    ) -> (H, OrderId, OrderId, OrderId, Vec<OutputEvent>) {
        let mut h = H::new(0, policy);
        let own = h.limit(1, 1, Sell, 100, 2);
        let other = h.limit(2, 2, Sell, 100, 2);
        let (taker, out) = h.order(3, 1, Buy, Limit, 100, 3);
        (h, own, other, taker, out)
    }

    #[test]
    fn self_trade_allow_trades_but_moves_nothing() {
        let (h, own, other, _, out) = self_trade_case(SelfTradePolicy::Allow);
        assert_eq!(fills(&out), vec![(own, 100, 2), (other, 100, 1)]);
        // The self-fill nets to zero; only the fill with account 2 counts.
        assert_eq!(h.position(1), 1);
        assert_eq!(h.quote(1), -100);
    }

    #[test]
    fn self_trade_cancel_taker_keeps_maker() {
        let (h, own, _, taker, out) = self_trade_case(SelfTradePolicy::CancelTaker);
        assert!(trades(&out).is_empty());
        assert_eq!(
            cancelled(&out, taker),
            Some((3, CancelReason::SelfTradeTaker))
        );
        assert_eq!(h.resting(own), Some(2));
    }

    #[test]
    fn self_trade_cancel_maker_keeps_matching() {
        let (h, own, other, taker, out) = self_trade_case(SelfTradePolicy::CancelMaker);
        assert_eq!(
            cancelled(&out, own),
            Some((2, CancelReason::SelfTradeMaker))
        );
        assert_eq!(fills(&out), vec![(other, 100, 2)]);
        assert_eq!(h.resting(taker), Some(1)); // limit remainder rests
    }

    #[test]
    fn self_trade_cancel_both() {
        let (h, own, other, taker, out) = self_trade_case(SelfTradePolicy::CancelBoth);
        assert_eq!(
            cancelled(&out, own),
            Some((2, CancelReason::SelfTradeMaker))
        );
        assert_eq!(
            cancelled(&out, taker),
            Some((3, CancelReason::SelfTradeTaker))
        );
        assert!(trades(&out).is_empty());
        assert_eq!(h.resting(other), Some(2));
    }

    // ------------------------------------------------------------ cancel, validation

    /// A cancel reaches the account's own order with that client order id,
    /// and no other account's.
    #[test]
    fn cancel_rules() {
        let mut h = H::plain();
        let id = h.limit(1, 1, Sell, 100, 4);
        let target = h.coid(id);
        // Account 2 has no order with that id.
        assert_eq!(
            rejected(&h.apply(2, cancel(2, target))),
            Some(RejectReason::UnknownOrder)
        );
        assert_eq!(h.resting(id), Some(4));
        // Account 2's own order with the same client order id is the one
        // its cancel reaches.
        let theirs = OrderId(h.eng.next_input_seq());
        h.apply_raw(3, sign_at(3, target, new_order(2, Buy, Limit, 90, 1)));
        let out = h.apply(4, cancel(2, target));
        assert_eq!(cancelled(&out, theirs), Some((1, CancelReason::UserCancel)));
        assert_eq!(h.resting(id), Some(4));
        let out = h.apply(5, cancel(1, target));
        assert_eq!(cancelled(&out, id), Some((4, CancelReason::UserCancel)));
        assert_eq!(
            rejected(&h.apply(6, cancel(1, target))),
            Some(RejectReason::UnknownOrder)
        );
    }

    /// While an order is live, no other order of its account may use its
    /// client order id.
    #[test]
    fn a_live_client_order_id_cannot_be_reused() {
        let mut h = H::plain();
        let first = sign_at(0, 7, new_order(1, Sell, Limit, 100, 1));
        h.apply_raw(0, first);
        // After the window the id is out of the seen-set, but the order
        // still rests.
        let t = WINDOW_PAST_NS + 1;
        let out = h.apply_raw(t, sign_at(t, 7, new_order(1, Sell, Limit, 101, 1)));
        assert_eq!(rejected(&out), Some(RejectReason::DuplicateClientOrderId));
        assert_eq!(h.eng.state().book.len(), 1);
        // Another account may use the same id.
        let out = h.apply_raw(t + 1, sign_at(t + 1, 7, new_order(2, Buy, Limit, 50, 1)));
        assert!(matches!(out.as_slice(), [OutputEvent::Accepted { .. }, ..]));
        // Once the order is gone, the id may be used again (after the
        // refused order's own seen-set entry has expired).
        h.apply(t + 2, cancel(1, 7));
        let t2 = 2 * WINDOW_PAST_NS + 2;
        let out = h.apply_raw(t2, sign_at(t2, 7, new_order(1, Sell, Limit, 102, 1)));
        assert!(matches!(out.as_slice(), [OutputEvent::Accepted { .. }, ..]));
    }

    #[test]
    fn bad_price_qty_and_time_are_rejected_without_effect() {
        let mut h = H::plain(); // max_price = max_qty = 1000
        h.limit(10, 1, Sell, 100, 1);
        let before = h.eng.state().clone();
        let cases = [
            (
                new_order(1, Buy, Limit, 0, 1),
                RejectReason::PriceOutOfRange,
            ),
            (
                new_order(1, Buy, Limit, 1_001, 1),
                RejectReason::PriceOutOfRange,
            ),
            (
                new_order(1, Buy, Limit, 100, 0),
                RejectReason::QtyOutOfRange,
            ),
            (
                new_order(1, Buy, Limit, 100, 1_001),
                RejectReason::QtyOutOfRange,
            ),
        ];
        for (body, reason) in cases {
            assert_eq!(rejected(&h.apply(10, body)), Some(reason));
        }
        let out = h.apply(9, new_order(1, Buy, Limit, 100, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TimestampDecreased));
        assert_eq!(h.eng.state(), &before);
        assert_eq!(h.eng.last_ts().0, 10);
    }

    #[test]
    fn bound_values_are_accepted() {
        let mut h = H::plain();
        let (_, out) = h.order(1, 1, Sell, Limit, 1_000, 1_000);
        assert!(matches!(out[0], OutputEvent::Accepted { .. }));
        let (_, out) = h.order(1, 1, Buy, Limit, 1, 1);
        assert!(matches!(out[0], OutputEvent::Accepted { .. }));
    }

    // ------------------------------------------------------------ speed bump

    /// Places a limit order with a speed bump on and releases it, so it
    /// rests. Returns its id.
    fn rest_now(h: &mut H, ts: u64, account: u64, side: Side, price: u64, qty: u64) -> OrderId {
        let id = h.limit(ts, account, side, price, qty);
        h.apply(ts + BUMP, InputBody::Tick);
        assert!(h.resting(id).is_some(), "{id:?} did not rest");
        id
    }

    const BUMP: u64 = 1_000;

    #[test]
    fn crossing_order_waits_for_the_bump_and_trades_at_release_time() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        let maker = rest_now(&mut h, 0, 1, Sell, 100, 1);
        let (taker, out) = h.order(1_010, 2, Buy, Limit, 100, 1);
        assert!(matches!(
            out.as_slice(),
            [OutputEvent::Accepted { .. }, OutputEvent::Delayed { release_ts, .. }]
                if release_ts.0 == 2_010
        ));
        assert!(h.apply(2_009, InputBody::Tick).is_empty());
        // The first event at or after 2010 releases it; the fill is stamped 2010.
        let mut out = Vec::new();
        h.eng.apply(
            &crate::InputEvent {
                ts: crate::Ts(5_000),
                body: InputBody::Tick,
            },
            &mut out,
        );
        assert!(matches!(out[0].event, OutputEvent::Released { order } if order == taker));
        let t = trades(&out.iter().map(|r| r.event).collect::<Vec<_>>());
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].maker_order, maker);
        assert_eq!(out[1].ts.0, 2_010);
    }

    /// The bump delays every new order, not only crossing ones.
    #[test]
    fn makers_wait_out_the_bump_too() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        let (id, out) = h.order(0, 1, Sell, Limit, 101, 1); // empty book
        assert!(matches!(
            out.as_slice(),
            [OutputEvent::Accepted { .. }, OutputEvent::Delayed { release_ts, .. }]
                if release_ts.0 == BUMP
        ));
        assert_eq!(h.resting(id), None);
        let out = h.apply(BUMP, InputBody::Tick);
        assert!(matches!(
            out.as_slice(),
            [OutputEvent::Released { .. }, OutputEvent::Rested { .. }]
        ));
        assert_eq!(h.resting(id), Some(1));
    }

    /// With every order delayed, a later order cannot queue ahead of an
    /// earlier one at the same price.
    #[test]
    fn a_later_order_never_queues_ahead_of_an_earlier_delayed_one() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        let ask = rest_now(&mut h, 0, 1, Sell, 100, 1);
        let (earlier, _) = h.order(1_010, 2, Buy, Limit, 100, 1); // due 2010
        h.apply(1_015, h.cancel_of(1, ask));
        let (later, _) = h.order(1_020, 3, Buy, Limit, 100, 1); // due 2020
        h.apply(2_020, InputBody::Tick); // both released and rest, in id order
        assert_eq!(h.resting(earlier), Some(1));
        assert_eq!(h.resting(later), Some(1));
        h.order(2_030, 4, Sell, Limit, 100, 1); // due 3030
        let out = h.apply(4_000, InputBody::Tick);
        assert_eq!(fills(&out), vec![(earlier, 100, 1)]);
    }

    #[test]
    fn delayed_ioc_with_nothing_to_hit_is_cancelled() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        let ask = rest_now(&mut h, 0, 1, Sell, 100, 1);
        let (ioc, _) = h.order(1_010, 2, Buy, Ioc, 100, 1); // due 2010
        h.apply(
            1_020, // cancels are not delayed
            h.cancel_of(1, ask),
        );
        let out = h.apply(2_010, InputBody::Tick);
        assert_eq!(cancelled(&out, ioc), Some((1, CancelReason::IocRemainder)));
    }

    #[test]
    fn delayed_order_can_be_cancelled() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        let (id, _) = h.order(10, 2, Buy, Limit, 100, 1);
        let out = h.apply(20, h.cancel_of(2, id));
        assert_eq!(cancelled(&out, id), Some((1, CancelReason::UserCancel)));
        assert!(h.apply(2_000, InputBody::Tick).is_empty());
    }

    /// Every order is delayed, so even a non-crossing order is rejected when
    /// `ts + bump` overflows.
    #[test]
    fn bump_overflowing_u64_is_rejected() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        // At u64::MAX every order has expired, so the overflow is shown one
        // ns earlier.
        let out = h.apply(u64::MAX - 1, new_order(2, Buy, Limit, 100, 1)); // empty book
        assert_eq!(rejected(&out), Some(RejectReason::TimestampOverflow));
    }

    // ------------------------------------------------------- fills settle

    use crate::types::STALE_FILL_NS;
    use crate::{Fault, FillId};

    fn finalize(h: &mut H, ts: u64, fill: FillId) -> Vec<OutputEvent> {
        h.apply(ts, InputBody::Finalize { fill })
    }

    fn rollback(h: &mut H, ts: u64, fill: FillId, at_fault: Fault) -> Vec<OutputEvent> {
        h.apply(ts, InputBody::Rollback { fill, at_fault })
    }

    fn account(h: &H, id: u64) -> crate::Account {
        h.eng
            .state()
            .accounts
            .get(&AccountId(id))
            .copied()
            .unwrap_or_default()
    }

    fn pending(h: &H) -> Vec<FillId> {
        h.eng.pending_fills().collect()
    }

    fn rolled_back(events: &[OutputEvent]) -> Vec<(FillId, RevertReason)> {
        events
            .iter()
            .filter_map(|e| match e {
                OutputEvent::FillRolledBack { fill, reason } => Some((*fill, *reason)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn finalize_moves_a_fill_into_both_settled_balances() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 5);
        let (_, out) = h.order(2, 3, Buy, Limit, 100, 2);
        let f = trades(&out)[0].fill;
        // Confirmed: live balances move, settled ones do not.
        assert_eq!((h.position(3), h.quote(3)), (2, -200));
        assert_eq!(account(&h, 3).settled_position, 0);
        assert_eq!(pending(&h), [f]);
        assert_eq!(
            finalize(&mut h, 3, f),
            [OutputEvent::FillFinalized { fill: f }]
        );
        for (id, lots, quote) in [(3, 2, -200), (1, -2, 200)] {
            let a = account(&h, id);
            assert_eq!((a.settled_position, a.settled_quote), (lots, quote));
            assert_eq!((a.position, a.quote), (lots, quote));
        }
        assert!(pending(&h).is_empty());
        // Finalized, or never made: not pending.
        for fill in [f, FillId(99)] {
            let not = Some(RejectReason::FillNotPending);
            assert_eq!(rejected(&finalize(&mut h, 4, fill)), not);
            assert_eq!(rejected(&rollback(&mut h, 4, fill, Fault::Maker)), not);
        }
    }

    #[test]
    fn maker_at_fault_cancels_the_maker_and_matches_the_taker_again() {
        let mut h = H::plain();
        let a1 = h.limit(1, 1, Sell, 100, 5);
        let a2 = h.limit(2, 2, Sell, 101, 5);
        let (taker, out) = h.order(3, 3, Buy, Limit, 101, 3);
        let f0 = trades(&out)[0].fill;
        assert_eq!(fills(&out), [(a1, 100, 3)]);
        let out = rollback(&mut h, 4, f0, Fault::Maker);
        assert_eq!(rolled_back(&out), [(f0, RevertReason::MakerAtFault)]);
        // The maker's 2 lots left are cancelled; the taker's 3 come back and
        // take a2's best price now.
        assert_eq!(cancelled(&out, a1), Some((2, CancelReason::MakerAtFault)));
        assert!(out.contains(&OutputEvent::Rematched {
            order: taker,
            qty: Qty(3)
        }));
        let t = trades(&out);
        assert_eq!(fills(&out), [(a2, 101, 3)]);
        assert!(t[0].fill > f0);
        assert_eq!(t[0].taker_order, taker);
        assert_eq!((h.position(1), h.quote(1)), (0, 0));
        assert_eq!((h.position(3), h.quote(3)), (3, -303));
        assert_eq!((h.position(2), h.quote(2)), (-3, 303));
        assert_eq!(pending(&h), [t[0].fill]);
        assert_eq!(h.resting(a1), None);
        assert_eq!(h.resting(a2), Some(2));
    }

    #[test]
    fn the_taker_rests_its_remainder_and_restored_lots_with_new_priority() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 2);
        let (taker, out) = h.order(2, 3, Buy, Limit, 100, 5);
        let f0 = trades(&out)[0].fill;
        assert_eq!(h.resting(taker), Some(3));
        let later = h.limit(3, 4, Buy, 100, 1);
        let out = rollback(&mut h, 4, f0, Fault::Maker);
        assert!(out.contains(&OutputEvent::Rematched {
            order: taker,
            qty: Qty(5)
        }));
        assert_eq!(h.resting(taker), Some(5));
        // `later` is now first in time at 100.
        let (_, out) = h.order(5, 5, Sell, Ioc, 100, 1);
        assert_eq!(fills(&out), [(later, 100, 1)]);
    }

    #[test]
    fn restored_lots_of_an_ioc_or_an_expired_order_are_cancelled() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 5);
        let (ioc, out) = h.order(2, 3, Buy, Ioc, 100, 1);
        let out = rollback(&mut h, 3, trades(&out)[0].fill, Fault::Maker);
        assert_eq!(cancelled(&out, ioc), Some((1, CancelReason::IocRemainder)));
        assert!(trades(&out).is_empty());

        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 5);
        let taker = OrderId(h.eng.next_input_seq());
        let out = h.apply(2, order_with(3, Buy, 100, 1, 2, 77, 10));
        let out = rollback(&mut h, 10, trades(&out)[0].fill, Fault::Maker);
        assert_eq!(cancelled(&out, taker), Some((1, CancelReason::Expired)));
    }

    #[test]
    fn taker_at_fault_reverts_the_whole_match_and_nothing_else() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 2);
        let a2 = h.limit(2, 2, Sell, 101, 2);
        let (_, out) = h.order(3, 3, Buy, Limit, 101, 3);
        let first: Vec<FillId> = trades(&out).iter().map(|t| t.fill).collect();
        assert_eq!(first.len(), 2);
        let (_, out) = h.order(4, 5, Buy, Limit, 101, 1);
        let other = trades(&out)[0].fill;
        let book = h.eng.state().book.clone();
        let out = rollback(&mut h, 5, first[1], Fault::Taker);
        assert_eq!(
            rolled_back(&out),
            first
                .iter()
                .map(|f| (*f, RevertReason::TakerAtFault))
                .collect::<Vec<_>>()
        );
        assert_eq!(out.len(), 2);
        assert_eq!(h.eng.state().book, book);
        assert_eq!(h.resting(a2), None);
        assert_eq!(pending(&h), [other]);
        assert_eq!((h.position(3), h.quote(3)), (0, 0));
        assert_eq!((h.position(1), h.quote(1)), (0, 0));
        assert_eq!((h.position(2), h.quote(2)), (-1, 101));
    }

    #[test]
    fn a_fill_pending_more_than_five_minutes_is_reverted_as_stale() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 5);
        let (_, out) = h.order(10, 3, Buy, Limit, 100, 2);
        let f = trades(&out)[0].fill;
        // A refused input does not move time, so it reverts nothing.
        let out = h.apply(u64::MAX, new_order(3, Buy, Limit, 0, 1));
        assert_eq!(rejected(&out), Some(RejectReason::PriceOutOfRange));
        assert!(h.apply(10 + STALE_FILL_NS, InputBody::Tick).is_empty());
        let out = h.apply(11 + STALE_FILL_NS, InputBody::Tick);
        assert_eq!(rolled_back(&out), [(f, RevertReason::Stale)]);
        assert_eq!((h.position(3), h.quote(3)), (0, 0));
        assert!(pending(&h).is_empty());
    }

    #[test]
    fn stale_reverts_come_before_each_release_at_its_time() {
        let mut h = H::new(100, SelfTradePolicy::default());
        h.order(1, 1, Sell, PostOnly, 100, 5);
        h.order(10, 3, Buy, Limit, 100, 1);
        let out = h.apply(200, InputBody::Tick);
        let f0 = trades(&out)[0].fill;
        // Sent when f0 is not yet stale; released after it is.
        let prev = 110 + STALE_FILL_NS;
        h.order(prev, 4, Buy, Limit, 100, 1);
        let now = prev + 100 + STALE_FILL_NS + 1;
        let mut out = Vec::new();
        let ev = crate::InputEvent {
            ts: Ts(now),
            body: InputBody::Tick,
        };
        h.eng.apply(&ev, &mut out);
        assert!(out.windows(2).all(|w| w[0].ts <= w[1].ts), "{out:?}");
        let first = &out[0];
        let reason = RevertReason::Stale;
        assert_eq!(
            first.event,
            OutputEvent::FillRolledBack { fill: f0, reason }
        );
        assert_eq!(first.ts, Ts(prev + 100));
        // The fill this input made is over 5 min old at the input's time.
        let events: Vec<_> = out.iter().map(|r| r.event).collect();
        let f1 = trades(&events)[0].fill;
        assert_eq!(rolled_back(&events), [(f0, reason), (f1, reason)]);
        assert_eq!(out.last().map(|r| r.ts), Some(Ts(now)));
        assert!(pending(&h).is_empty());
    }

    /// A match is one matching pass: lots matched again in the same input
    /// form a match of their own.
    #[test]
    fn taker_at_fault_reverts_only_its_own_matching_pass() {
        let mut h = H::new(100, SelfTradePolicy::default());
        for account in [1, 2, 4] {
            h.order(1, account, Sell, PostOnly, 100, 1);
        }
        h.order(10, 3, Buy, Limit, 100, 2);
        // The release makes fills 0 and 1; the rollback matches fill 1's
        // lot again, as fill 2, in the same input.
        let out = rollback(&mut h, 200, FillId(1), Fault::Maker);
        assert_eq!(trades(&out).len(), 3);
        let out = rollback(&mut h, 300, FillId(0), Fault::Taker);
        let reason = RevertReason::TakerAtFault;
        assert_eq!(rolled_back(&out), [(FillId(0), reason)]);
        assert_eq!(pending(&h), [FillId(2)]);
    }

    #[test]
    fn a_small_book_churning_many_orders_keeps_its_change_record() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 500, 1);
        h.eng.root();
        for i in 0..200u64 {
            let id = h.limit(2 + 2 * i, 2, Buy, 100, 1);
            let c = h.cancel_of(2, id);
            h.apply(3 + 2 * i, c);
        }
        let mut probe = h.eng.clone();
        assert_eq!(probe.state.book.take_changed().map(|k| k.len()), Some(200));
    }

    #[test]
    fn a_root_after_too_many_changes_to_record_is_rebuilt_in_full() {
        use crate::test_util::sign_at;
        use crate::{InputEvent, Ts};
        use OutputEvent::Accepted;
        let ev = |ts, body| InputEvent { ts: Ts(ts), body };
        let mut h = H::plain();
        h.limit(1, 1, Sell, 500, 1);
        assert_eq!(h.eng.root(), crate::commit::full_root(&h.eng));
        // Each order placed and cancelled leaves a removed key behind.
        let n = crate::state::CHANGED_SLACK as u64 + 2;
        let mut out = Vec::new();
        for i in 0..n {
            let (a, coid) = (2 + i % 19, 1_000_000 + i);
            let order = new_order(a, Buy, Limit, 100, 1);
            let ts = 2 + 2 * i;
            h.eng.apply(&ev(ts, sign_at(ts, coid, order)), &mut out);
            let ts = ts + 1;
            h.eng
                .apply(&ev(ts, sign_at(ts, coid + n, cancel(a, coid))), &mut out);
        }
        let placed = out
            .iter()
            .filter(|r| matches!(r.event, Accepted { .. }))
            .count();
        assert_eq!(placed as u64, n);
        // A change once the record has given up goes unrecorded.
        let ts = 2 * n + 10;
        h.limit(ts, 2, Buy, 90, 1);
        let mut probe = h.eng.clone();
        assert!(probe.state.book.take_changed().is_none());
        assert_eq!(h.eng.root(), crate::commit::full_root(&h.eng));
        // Recording resumes after the rebuild.
        h.limit(ts + 1, 3, Buy, 100, 1);
        let mut probe = h.eng.clone();
        assert_eq!(probe.state.book.take_changed().map(|k| k.len()), Some(1));
        assert_eq!(h.eng.root(), crate::commit::full_root(&h.eng));
    }

    #[test]
    fn a_cancelled_taker_never_comes_back() {
        // After too many reverts.
        let mut c = common::config(0, SelfTradePolicy::default());
        c.max_reverts = 1;
        let mut h = H::with_config(c);
        for account in [1, 2, 4] {
            h.limit(1, account, Sell, 100, 1);
        }
        let (taker, out) = h.order(2, 3, Buy, Limit, 100, 3);
        let fills: Vec<FillId> = trades(&out).iter().map(|t| t.fill).collect();
        let out = rollback(&mut h, 3, fills[0], Fault::Maker);
        assert_eq!(
            cancelled(&out, taker),
            Some((1, CancelReason::TooManyReverts))
        );
        let out = rollback(&mut h, 4, fills[1], Fault::Maker);
        assert_eq!(cancelled(&out, taker), Some((1, CancelReason::TakerEnded)));
        assert!(trades(&out).is_empty());
        assert_eq!(h.resting(taker), None);

        // After the user cancels it.
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 1);
        h.limit(2, 2, Sell, 101, 5);
        let (taker, out) = h.order(3, 3, Buy, Limit, 100, 5);
        let f = trades(&out)[0].fill;
        let cancel = h.cancel_of(3, taker);
        h.apply(4, cancel);
        h.limit(5, 4, Sell, 100, 5);
        let out = rollback(&mut h, 6, f, Fault::Maker);
        assert_eq!(cancelled(&out, taker), Some((1, CancelReason::TakerEnded)));
        assert!(trades(&out).is_empty());
        assert_eq!(h.resting(taker), None);
        assert!(h.eng.state().ended.is_empty());
    }

    #[test]
    fn a_taker_is_cancelled_after_max_reverts_in_a_row() {
        let mut c = common::config(0, SelfTradePolicy::default());
        c.max_reverts = 2;
        let mut h = H::with_config(c);
        for account in [1, 2, 4] {
            h.limit(1, account, Sell, 100, 1);
        }
        let (taker, out) = h.order(2, 3, Buy, Limit, 100, 1);
        let out = rollback(&mut h, 3, trades(&out)[0].fill, Fault::Maker);
        let again = trades(&out)[0].fill;
        assert_eq!(h.eng.state().reverts.get(&taker), Some(&1));
        let out = rollback(&mut h, 4, again, Fault::Maker);
        assert_eq!(
            cancelled(&out, taker),
            Some((1, CancelReason::TooManyReverts))
        );
        assert!(trades(&out).is_empty());
        assert!(h.eng.state().reverts.is_empty());

        // A finalized fill in between starts the count again.
        let mut h = H::with_config(c);
        for account in [1, 2, 4] {
            h.limit(1, account, Sell, 100, 1);
        }
        let (taker, out) = h.order(2, 3, Buy, Limit, 100, 2);
        let (f0, f1) = (trades(&out)[0].fill, trades(&out)[1].fill);
        let out = rollback(&mut h, 3, f0, Fault::Maker);
        let f2 = trades(&out)[0].fill;
        finalize(&mut h, 4, f1);
        assert_eq!(h.eng.state().reverts.get(&taker), None);
        let out = rollback(&mut h, 5, f2, Fault::Maker);
        assert_eq!(cancelled(&out, taker), None);
        assert_eq!(h.resting(taker), Some(1));
        // No pending fill as taker left: no count kept.
        assert!(h.eng.state().reverts.is_empty());
    }

    /// A rematched fill can outlive the seen-set's hold on the taker's id,
    /// which the account may then give to a new order.
    #[test]
    fn restored_lots_cannot_rest_under_a_client_order_id_given_away() {
        const MIN: u64 = 60_000_000_000;
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 2);
        let taker = OrderId(h.eng.next_input_seq());
        let out = h.apply_raw(2, signed_order(2, 500, 3, Buy, 100, 2));
        let f0 = trades(&out)[0].fill;
        h.limit(3, 2, Sell, 100, 2);
        let out = rollback(&mut h, 4 * MIN, f0, Fault::Maker);
        let f1 = trades(&out)[0].fill;
        // Six minutes on, the order is done and its id is free again.
        let reuse = h.limit_with_coid(6 * MIN, 3, Buy, 90, 1, 500);
        assert_eq!(h.resting(reuse), Some(1));
        let out = rollback(&mut h, 7 * MIN, f1, Fault::Maker);
        assert_eq!(
            cancelled(&out, taker),
            Some((2, CancelReason::ClientOrderIdTaken))
        );
        assert_eq!(h.resting(reuse), Some(1));
    }

    #[test]
    fn the_pending_fill_cap_cancels_the_rest_of_the_taker() {
        let mut c = common::config(0, SelfTradePolicy::default());
        c.max_pending_fills = 1;
        let mut h = H::with_config(c);
        h.limit(1, 1, Sell, 100, 1);
        h.limit(2, 2, Sell, 100, 1);
        let (taker, out) = h.order(3, 3, Buy, Limit, 100, 2);
        assert_eq!(trades(&out).len(), 1);
        assert_eq!(
            cancelled(&out, taker),
            Some((1, CancelReason::PendingFillsFull))
        );
        finalize(&mut h, 4, trades(&out)[0].fill);
        let (_, out) = h.order(5, 3, Buy, Limit, 100, 1);
        assert_eq!(trades(&out).len(), 1);
    }

    /// A buys 2^62 lots at 2^63 ticks from B, then sells them back, four
    /// times: live balances stay in range, but four buys' notional (2^127)
    /// does not fit in B's quote.
    fn round_trips() -> (H, Vec<FillId>) {
        let (big, lots) = (1u64 << 63, 1u64 << 62);
        let mut h = H::with_config(big_config());
        let mut fs = Vec::new();
        for i in 0..4 {
            let ts = 10 * i + 1;
            h.limit(ts, 2, Sell, big, lots);
            fs.push(trades(&h.order(ts + 1, 1, Buy, Limit, big, lots).1)[0].fill);
            h.limit(ts + 2, 2, Buy, big, lots);
            fs.push(trades(&h.order(ts + 3, 1, Sell, Limit, big, lots).1)[0].fill);
        }
        assert_eq!(h.quote(1), 0);
        (h, fs)
    }

    #[test]
    fn a_settle_that_would_overflow_a_balance_is_refused() {
        let (mut h, fs) = round_trips();
        let overflow = Some(RejectReason::BalanceOverflow);
        // Finalizing the four buys.
        for f in [fs[0], fs[2], fs[4]] {
            assert!(rejected(&finalize(&mut h, 100, f)).is_none());
        }
        let before = h.eng.state().clone();
        assert_eq!(rejected(&finalize(&mut h, 100, fs[6])), overflow);
        assert_eq!(h.eng.state(), &before);
        // Undoing the four sells is refused the same way, and so is a
        // stale revert, which then stops at that fill.
        let (mut h, fs) = round_trips();
        for f in [fs[1], fs[3], fs[5]] {
            assert!(rejected(&rollback(&mut h, 100, f, Fault::Taker)).is_none());
        }
        let before = h.eng.state().clone();
        let out = rollback(&mut h, 100, fs[7], Fault::Taker);
        assert_eq!(rejected(&out), overflow);
        assert_eq!(h.eng.state(), &before);
        // B buys from A, then sells to C four times: undoing the first fill
        // would put B's quote at 4 · 2^125. The sweep stops there.
        let mut h = H::with_config(big_config());
        let (big, lots) = (1u64 << 63, 1u64 << 62);
        h.limit(1, 2, Buy, big, lots);
        h.order(2, 1, Sell, Limit, big, lots);
        for i in 0..4 {
            h.limit(3 + 2 * i, 3, Buy, big, lots);
            h.order(4 + 2 * i, 2, Sell, Limit, big, lots);
        }
        let before = pending(&h);
        assert_eq!(before.len(), 5);
        let out = h.apply(100 + STALE_FILL_NS, InputBody::Tick);
        assert!(rolled_back(&out).is_empty());
        assert_eq!(pending(&h), before);
    }

    /// A taker at fault buys from 2 and 3 in one pass; 3 then buys
    /// twice more, so undoing its sale would overflow its quote. The
    /// sale from 2, undone first, is redone.
    #[test]
    fn a_refused_taker_fault_rollback_changes_nothing() {
        let mut h = H::with_config(big_config());
        let (big, lots) = (1u64 << 63, 1u64 << 62);
        let mut ts = 0;
        let mut buy = |h: &mut H, buyer, seller| {
            ts += 2;
            h.limit(ts, seller, Sell, big, lots);
            h.order(ts + 1, buyer, Buy, Limit, big, lots);
        };
        for _ in 0..3 {
            buy(&mut h, 3, 4);
        }
        h.limit(20, 2, Sell, big, lots);
        h.limit(21, 3, Sell, big, lots);
        let (_, out) = h.order(22, 1, Buy, Limit, big, 2 * lots);
        let match_fills: Vec<FillId> = trades(&out).iter().map(|t| t.fill).collect();
        assert_eq!(match_fills.len(), 2);
        let mut ts = 30;
        for _ in 0..2 {
            ts += 2;
            h.limit(ts, 5, Sell, big, lots);
            h.order(ts + 1, 3, Buy, Limit, big, lots);
        }
        assert_eq!(h.quote(3), i128::MIN);
        let before = h.eng.state().clone();
        let out = rollback(&mut h, 40, match_fills[0], Fault::Taker);
        assert_eq!(rejected(&out), Some(RejectReason::BalanceOverflow));
        assert_eq!(h.eng.state(), &before);
    }

    fn big_config() -> crate::Config {
        let mut c = common::config(0, SelfTradePolicy::default());
        c.max_price = crate::Price(u64::MAX);
        c.max_qty = Qty(u64::MAX);
        c
    }

    #[test]
    fn checkpoints_are_numbered_and_change_no_state() {
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 5);
        let before = h.eng.state().clone();
        for n in 0..3 {
            let out = h.apply(2, InputBody::Checkpoint);
            assert_eq!(out, [OutputEvent::Checkpointed { checkpoint: n }]);
        }
        assert_eq!(h.eng.state(), &before);
        assert_eq!(h.eng.next_checkpoint(), 3);
    }

    #[test]
    fn invalid_config_is_refused() {
        let valid = |c| common::raw_header(c).validate().is_ok();
        let mut c = common::config(0, SelfTradePolicy::default());
        c.speed_bump_ns = crate::MAX_SPEED_BUMP_NS + 1;
        assert!(!valid(c));
        c.speed_bump_ns = crate::MAX_SPEED_BUMP_NS;
        assert!(valid(c));
        c.max_qty = Qty(0);
        assert!(!valid(c));
        // The per-account cap must be 1..=max_open_orders.
        let mut c = common::config(0, SelfTradePolicy::default());
        c.max_open_orders_per_account = c.max_open_orders + 1;
        assert!(!valid(c));
        c.max_open_orders_per_account = 0;
        assert!(!valid(c));
        c.max_open_orders_per_account = c.max_open_orders;
        assert!(valid(c));
    }

    /// The default policy cancels the resting order.
    #[test]
    fn default_self_trade_policy_is_cancel_maker() {
        assert_eq!(SelfTradePolicy::default(), SelfTradePolicy::CancelMaker);
    }

    // ------------------------------------------------------------ self-trade and release edge cases

    #[test]
    fn self_trade_mid_sweep_keeps_earlier_fills() {
        let mut h = H::new(0, SelfTradePolicy::CancelTaker);
        let other = h.limit(1, 2, Sell, 99, 2);
        let own = h.limit(2, 1, Sell, 100, 2);
        let (taker, out) = h.order(3, 1, Buy, Limit, 100, 5);
        // 2 @ 99 trade first; then the own order is next, so the rest (3) is cancelled.
        assert_eq!(fills(&out), vec![(other, 99, 2)]);
        assert_eq!(
            cancelled(&out, taker),
            Some((3, CancelReason::SelfTradeTaker))
        );
        assert_eq!(h.resting(own), Some(2));
        assert_eq!(h.position(1), 2);
    }

    #[test]
    fn reduce_only_that_cannot_trade_never_cancels_own_orders() {
        // `Allow` included: a reduce-only order cancels its own resting
        // order under every policy, but only if it could trade.
        for policy in [
            SelfTradePolicy::CancelMaker,
            SelfTradePolicy::CancelBoth,
            SelfTradePolicy::Allow,
        ] {
            let mut h = H::new(0, policy);
            let own = h.limit(1, 1, Sell, 100, 2); // account 1 is flat
            let (id, out) = h.order(2, 1, Buy, ReduceOnlyIoc, 100, 1);
            assert_eq!(cancelled(&out, id), Some((1, CancelReason::ReduceOnly)));
            assert_eq!(cancelled(&out, own), None, "{policy:?}");
            assert_eq!(h.resting(own), Some(2));
        }
    }

    #[test]
    fn delayed_orders_release_in_arrival_order_before_the_due_event() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        let ask = rest_now(&mut h, 0, 1, Sell, 100, 1);
        let (first, _) = h.order(1_010, 2, Buy, Limit, 100, 1); // due 2010
        let (second, _) = h.order(1_020, 3, Buy, Limit, 100, 1); // due 2020

        // A new order arriving exactly at 2020: both delayed orders go
        // first, and the new order itself waits.
        let (late, out) = h.order(2_020, 4, Buy, Limit, 90, 1);
        let released: Vec<_> = out
            .iter()
            .filter_map(|e| match e {
                OutputEvent::Released { order } => Some(*order),
                _ => None,
            })
            .collect();
        assert_eq!(released, vec![first, second]);
        // Only one ask: `first` takes it, `second` rests, `late` waits.
        assert_eq!(fills(&out), vec![(ask, 100, 1)]);
        assert_eq!(h.resting(second), Some(1));
        assert!(h.eng.state().delayed.contains_key(&late));
        h.apply(3_020, InputBody::Tick);
        let rested_prio = |id: OrderId| h.eng.state().book.order(id).map(|o| o.priority);
        assert!(rested_prio(second) < rested_prio(late));
    }

    #[test]
    fn reduce_only_cap_is_checked_at_release_not_arrival() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        rest_now(&mut h, 0, 2, Sell, 100, 3);
        h.order(1_001, 1, Buy, Limit, 100, 3); // due 2001
        h.apply(2_001, InputBody::Tick); // account 1 is now long 3
        assert_eq!(h.position(1), 3);
        let bid = h.limit(2_002, 3, Buy, 100, 5); // due 3002
        h.limit(2_003, 1, Sell, 101, 2); // due 3003
        h.apply(3_003, InputBody::Tick); // both rest: bid 100, ask 101
        h.order(3_004, 5, Buy, Limit, 101, 2); // due 4004
        let (id, _) = h.order(3_005, 1, Sell, ReduceOnlyIoc, 100, 5); // due 4005

        // At arrival the cap was 3. The buy released at 4004 hits account
        // 1's ask first, leaving it long 1, so at release the cap is 1.
        let out = h.apply(5_000, InputBody::Tick);
        let ro: Vec<_> = trades(&out)
            .into_iter()
            .filter(|t| t.taker_order == id)
            .map(|t| (t.maker_order, t.price.0, t.qty.0))
            .collect();
        assert_eq!(ro, vec![(bid, 100, 1)]);
        assert_eq!(cancelled(&out, id), Some((4, CancelReason::ReduceOnly)));
        assert_eq!(h.position(1), 0);
    }

    #[test]
    fn notional_overflow_cancels_the_taker_and_changes_nothing() {
        let cfg = crate::Config {
            max_price: crate::Price(u64::MAX),
            max_qty: Qty(u64::MAX),
            speed_bump_ns: 0,
            self_trade: SelfTradePolicy::default(),
            max_open_orders: 10,
            max_pending_fills: 2,
            max_reverts: 3,
            max_open_orders_per_account: 10,
            max_recent_orders_per_key: 10,
        };
        let mut eng = Engine::new(&common::header(cfg));
        let mut out = Vec::new();
        let order = |account, side| crate::InputEvent {
            ts: crate::Ts(1),
            body: common::sign_at(
                1,
                account,
                new_order(account, side, Limit, u64::MAX, u64::MAX),
            ),
        };
        eng.apply(&order(1, Sell), &mut out);
        let before = eng.state().clone();
        out.clear();
        eng.apply(&order(2, Buy), &mut out);
        // u64::MAX * u64::MAX does not fit in i128.
        let events: Vec<_> = out.iter().map(|r| r.event).collect();
        assert!(trades(&events).is_empty());
        assert_eq!(
            cancelled(&events, OrderId(1)),
            Some((u64::MAX, CancelReason::Overflow))
        );
        // Book and balances unchanged; only the buyer is now tracked.
        assert_eq!(eng.state().book, before.book);
        assert!(eng
            .state()
            .accounts
            .values()
            .all(|a| (a.position, a.quote) == (0, 0)));
    }

    #[test]
    fn stateless_reject_does_not_advance_time_or_release() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        h.order(10, 2, Buy, Limit, 100, 1); // due 1010
        let out = h.apply(u64::MAX, new_order(3, Buy, Limit, 0, 1));
        assert_eq!(rejected(&out), Some(RejectReason::PriceOutOfRange));
        assert_eq!(h.eng.last_ts().0, 10);
        assert_eq!(h.eng.state().delayed.len(), 1);
        // Later events are still accepted.
        assert!(!h.apply(11, new_order(3, Buy, Limit, 50, 1)).is_empty());
        assert_eq!(h.eng.last_ts().0, 11);
    }

    // ------------------------------------------------------------ post-only

    /// A post-only order never waits out the bump; it rests at once.
    #[test]
    fn post_only_rests_at_once_even_with_a_bump() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        let (id, out) = h.order(0, 1, Sell, PostOnly, 101, 1);
        assert!(matches!(
            out.as_slice(),
            [OutputEvent::Accepted { .. }, OutputEvent::Rested { .. }]
        ));
        assert_eq!(h.resting(id), Some(1));
    }

    /// A post-only order that would trade on arrival is refused before
    /// acceptance and changes nothing, with or without a bump.
    #[test]
    fn post_only_that_would_cross_is_rejected_without_effect() {
        for bump in [0, BUMP] {
            let mut h = H::new(bump, SelfTradePolicy::default());
            let ask = h.limit(0, 1, Sell, 100, 1);
            h.apply(bump, InputBody::Tick); // releases the ask if it waited
            assert_eq!(h.resting(ask), Some(1));
            let before = h.eng.state().clone();
            let out = h.apply(bump + 1, new_order(2, Buy, PostOnly, 100, 1));
            assert_eq!(rejected(&out), Some(RejectReason::PostOnlyWouldCross));
            assert_eq!(h.eng.state(), &before);
            // One tick below the ask does not cross, so it rests at once.
            let (bid, _) = h.order(bump + 2, 2, Buy, PostOnly, 99, 1);
            assert_eq!(h.resting(bid), Some(1));
        }
    }

    /// Only the book counts: an order still waiting out the bump is not in
    /// it, so a post-only order at its price rests, and becomes its maker.
    #[test]
    fn post_only_ignores_waiting_orders_and_can_be_their_maker() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        h.limit(0, 1, Sell, 100, 1); // waits until 1000
        let (bid, _) = h.order(10, 2, Buy, PostOnly, 100, 1);
        assert_eq!(h.resting(bid), Some(1));
        let out = h.apply(BUMP, InputBody::Tick);
        assert_eq!(fills(&out), vec![(bid, 100, 1)]);
    }

    /// A post-only order that crosses only its own resting orders cancels
    /// them and rests under every self-trade policy. It never trades.
    #[test]
    fn post_only_crossing_only_its_own_orders_cancels_them_and_rests() {
        use SelfTradePolicy::{Allow, CancelBoth, CancelMaker, CancelTaker};
        for policy in [Allow, CancelTaker, CancelMaker, CancelBoth] {
            let mut h = H::new(BUMP, policy);
            let near = rest_now(&mut h, 0, 1, Sell, 100, 2);
            let far = rest_now(&mut h, 2_000, 1, Sell, 101, 3);
            let other = rest_now(&mut h, 4_000, 2, Sell, 102, 1);
            let (bid, out) = h.order(6_000, 1, Buy, PostOnly, 101, 4);
            assert!(trades(&out).is_empty(), "{policy:?}: a post-only traded");
            assert_eq!(
                cancelled(&out, near),
                Some((2, CancelReason::SelfTradeMaker))
            );
            assert_eq!(
                cancelled(&out, far),
                Some((3, CancelReason::SelfTradeMaker))
            );
            // Best first.
            let at = |id| {
                out.iter()
                    .position(|e| matches!(e, OutputEvent::Cancelled { order, .. } if *order == id))
            };
            assert!(at(near) < at(far), "{policy:?}: not best first");
            assert_eq!(h.resting(near), None);
            assert_eq!(h.resting(far), None);
            assert_eq!(h.resting(bid), Some(4), "{policy:?}: did not rest");
            // Another account's order that it does not cross is untouched.
            assert_eq!(h.resting(other), Some(1));
        }
    }

    /// The caps count a post-only order's own crossing orders, so an
    /// account at its cap is refused and keeps its orders.
    #[test]
    fn post_only_at_the_account_cap_is_refused_though_its_cancels_would_make_room() {
        let mut h = capped_per_account(BUMP, 10, 1);
        let own = rest_now(&mut h, 0, 1, Sell, 100, 1);
        let before = h.eng.state().clone();
        let out = h.apply(2_000, new_order(1, Buy, PostOnly, 100, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyAccountOrders));
        assert_eq!(h.eng.state(), &before);
        assert_eq!(h.resting(own), Some(1));
    }

    /// If any live order it crosses belongs to another account, a post-only
    /// order is refused and cancels nothing, not even its own orders.
    #[test]
    fn post_only_crossing_another_accounts_order_is_refused_and_cancels_nothing() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        let own = rest_now(&mut h, 0, 1, Sell, 100, 1);
        let theirs = rest_now(&mut h, 2_000, 2, Sell, 101, 1);
        let before = h.eng.state().clone();
        let out = h.apply(4_000, new_order(1, Buy, PostOnly, 101, 1));
        assert_eq!(rejected(&out), Some(RejectReason::PostOnlyWouldCross));
        assert_eq!(h.eng.state(), &before);
        assert_eq!(h.resting(own), Some(1));
        assert_eq!(h.resting(theirs), Some(1));
    }

    /// A post-only order always rests, so the caps are checked before it
    /// is accepted.
    #[test]
    fn post_only_is_refused_before_acceptance_when_a_cap_is_full() {
        let mut h = capped_per_account(0, 10, 1);
        h.limit(1, 1, Sell, 100, 1);
        let out = h.apply(2, new_order(1, Sell, PostOnly, 101, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyAccountOrders));

        let mut h = capped(0, 1);
        h.limit(1, 1, Sell, 100, 1);
        let out = h.apply(2, new_order(2, Sell, PostOnly, 101, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyOpenOrders));
    }

    // ------------------------------------------------------------ resource caps

    fn capped_per_account(bump: u64, max_open_orders: u64, per_account: u64) -> H {
        let mut c = common::config(bump, SelfTradePolicy::default());
        c.max_open_orders = max_open_orders;
        c.max_open_orders_per_account = per_account;
        H::with_config(c)
    }

    fn capped(speed_bump_ns: u64, max_open_orders: u64) -> H {
        let mut c = common::config(speed_bump_ns, SelfTradePolicy::default());
        c.max_open_orders = max_open_orders;
        c.max_open_orders_per_account = max_open_orders;
        H::with_config(c)
    }

    #[test]
    fn full_book_cancels_remainder_but_still_lets_takers_trade() {
        let mut h = capped(0, 2);
        let a = h.limit(1, 1, Sell, 100, 1);
        h.limit(2, 1, Sell, 101, 1);
        // Book is full (2 open). A third limit order cannot rest.
        let (c, out) = h.order(3, 2, Sell, Limit, 102, 1);
        assert_eq!(cancelled(&out, c), Some((1, CancelReason::BookFull)));
        // A taker can still trade, which frees a slot.
        let (_, out) = h.order(4, 3, Buy, Limit, 100, 1);
        assert_eq!(fills(&out), vec![(a, 100, 1)]);
        let (d, out) = h.order(5, 2, Sell, Limit, 102, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Rested { .. })));
        assert_eq!(h.resting(d), Some(1));
    }

    /// A waiting IOC is outside the per-account cap, but the global cap
    /// counts and refuses it.
    #[test]
    fn a_waiting_ioc_is_outside_the_account_cap_but_not_the_global_cap() {
        let mut h = capped_per_account(BUMP, 5, 2);
        rest_now(&mut h, 0, 1, Sell, 105, 1);
        rest_now(&mut h, 2_000, 1, Sell, 106, 1); // account 1 is at its cap
        let out = h.apply(4_000, new_order(1, Buy, Limit, 90, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyAccountOrders));
        let (_, out) = h.order(4_001, 1, Buy, Ioc, 90, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
        let (_, out) = h.order(4_002, 1, Buy, Ioc, 90, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
        // Waiting IOCs do not use the account's slots: still at its cap
        // from the resting orders alone, not over it.
        let out = h.apply(4_003, new_order(1, Buy, Limit, 90, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyAccountOrders));
        // The global cap counts them: 2 resting + 2 waiting + 1 more = 5,
        // after which even another account's IOC is refused.
        let (_, out) = h.order(4_004, 2, Buy, Ioc, 90, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
        let out = h.apply(4_005, new_order(2, Buy, Ioc, 90, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyOpenOrders));
        assert!(h.eng.state().derived_counts_match());
    }

    /// Waiting IOCs have their own per-account cap. Limit-order slots and
    /// other accounts are unaffected, and a released IOC frees its slot.
    #[test]
    fn waiting_iocs_have_their_own_per_account_cap() {
        let mut h = capped_per_account(BUMP, 10, 2);
        for ts in [0, 1] {
            let (_, out) = h.order(ts, 1, Buy, Ioc, 90, 1);
            assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
        }
        let out = h.apply(2, new_order(1, Buy, Ioc, 90, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyAccountOrders));
        // Not its limit-order slots, and not another account's IOCs.
        let (_, out) = h.order(3, 1, Buy, Limit, 90, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
        let (_, out) = h.order(4, 2, Buy, Ioc, 90, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
        // Once its IOCs are released (unfilled, so cancelled), it may send more.
        let (_, out) = h.order(BUMP + 10, 1, Buy, Ioc, 90, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
        assert!(h.eng.state().derived_counts_match());
    }

    #[test]
    fn delayed_orders_count_toward_the_cap() {
        let mut h = capped(BUMP, 2);
        h.limit(0, 1, Sell, 100, 5); // waiting: 1 open
        h.order(1, 2, Buy, Limit, 100, 1); // waiting: 2 open
        let out = h.apply(2, new_order(3, Buy, Limit, 100, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyOpenOrders));
        assert_eq!(h.eng.state().delayed.len(), 2);
    }

    /// One account cannot take every slot: with no bump, a remainder that
    /// cannot rest is cancelled; with a bump, the order is refused.
    #[test]
    fn per_account_cap_limits_one_account_only() {
        let mut h = capped_per_account(0, 10, 2);
        h.limit(1, 1, Sell, 100, 1);
        h.limit(2, 1, Sell, 101, 1);
        let (c, out) = h.order(3, 1, Sell, Limit, 102, 1);
        assert_eq!(cancelled(&out, c), Some((1, CancelReason::AccountFull)));
        let other = h.limit(4, 2, Sell, 102, 1); // another account still rests
        assert_eq!(h.resting(other), Some(1));

        let mut h = capped_per_account(BUMP, 10, 2);
        h.limit(1, 1, Sell, 100, 1);
        h.limit(2, 1, Sell, 101, 1);
        let out = h.apply(3, new_order(1, Sell, Limit, 102, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyAccountOrders));
        let (_, out) = h.order(4, 2, Sell, Limit, 102, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
    }

    /// A full book does not refuse a liquidation: a waiting reduce-only
    /// order sits outside both caps, one per account.
    #[test]
    fn a_full_book_still_accepts_one_waiting_reduce_only_order_per_account() {
        let mut h = capped(BUMP, 3);
        rest_now(&mut h, 0, 2, Sell, 100, 1);
        h.order(1_001, 1, Buy, Limit, 100, 1); // due 2001
        h.apply(2_001, InputBody::Tick); // account 1 is long 1
        assert_eq!(h.position(1), 1);
        h.limit(2_002, 3, Sell, 200, 1);
        h.limit(2_003, 4, Sell, 201, 1);
        h.limit(2_004, 3, Sell, 202, 1); // 3 waiting: the book is full
        let out = h.apply(2_005, new_order(5, Buy, Ioc, 100, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyOpenOrders));
        let (ro, out) = h.order(2_006, 1, Sell, ReduceOnlyIoc, 1, 1);
        assert!(matches!(out.last(), Some(OutputEvent::Delayed { .. })));
        let out = h.apply(2_007, new_order(1, Sell, ReduceOnlyIoc, 1, 1));
        assert_eq!(rejected(&out), Some(RejectReason::ReduceOnlyPending));
        // At release no bid rests, so the remainder is cancelled; the order
        // got in and was released.
        let out = h.apply(4_000, InputBody::Tick);
        assert!(out
            .iter()
            .any(|e| matches!(e, OutputEvent::Released { order } if *order == ro)));
        assert_eq!(cancelled(&out, ro), Some((1, CancelReason::IocRemainder)));
    }

    /// A reduce-only order never trades with its own account under any
    /// policy: it cancels its own resting order and keeps matching.
    #[test]
    fn reduce_only_cancels_own_order_and_keeps_matching_under_every_policy() {
        for &policy in SelfTradePolicy::ALL {
            let mut h = H::new(0, policy);
            h.limit(1, 2, Sell, 100, 1);
            h.order(2, 1, Buy, Limit, 100, 1); // account 1 is long 1
            let own_bid = h.limit(3, 1, Buy, 100, 1_000);
            let other_bid = h.limit(4, 3, Buy, 100, 5); // behind own_bid in time
            let (id, out) = h.order(5, 1, Sell, ReduceOnlyIoc, 100, 1_000);
            assert_eq!(
                cancelled(&out, own_bid),
                Some((1_000, CancelReason::SelfTradeMaker)),
                "{policy:?}"
            );
            assert_eq!(fills(&out), vec![(other_bid, 100, 1)], "{policy:?}");
            assert_eq!(cancelled(&out, id), Some((999, CancelReason::ReduceOnly)));
            assert_eq!(h.position(1), 0);
        }
    }

    /// With the book full, a reduce-only order still gets in, waits, and
    /// at release reduces the position without flipping it.
    #[test]
    fn liquidation_at_a_full_book_fills_after_release() {
        let mut h = capped(BUMP, 3);
        rest_now(&mut h, 0, 2, Sell, 100, 2);
        h.order(1_001, 1, Buy, Limit, 100, 2); // due 2001
        h.apply(2_001, InputBody::Tick); // account 1 is long 2
        let bid = h.limit(2_002, 3, Buy, 90, 5); // due 3002
        h.limit(2_003, 4, Sell, 200, 1);
        h.limit(2_004, 4, Sell, 201, 1); // 3 waiting: the book is full
        let out = h.apply(2_005, new_order(5, Buy, Limit, 50, 1));
        assert_eq!(rejected(&out), Some(RejectReason::TooManyOpenOrders));
        let (ro, _) = h.order(2_006, 1, Sell, ReduceOnlyIoc, 90, 5); // due 3006
        let out = h.apply(4_000, InputBody::Tick);
        assert_eq!(
            trades(&out)
                .iter()
                .filter(|t| t.taker_order == ro)
                .map(|t| (t.maker_order, t.price.0, t.qty.0))
                .collect::<Vec<_>>(),
            vec![(bid, 90, 2)]
        );
        assert_eq!(cancelled(&out, ro), Some((3, CancelReason::ReduceOnly)));
        assert_eq!(h.position(1), 0);
    }

    /// An order counted against its account's cap on arrival still rests
    /// on release: its own slot is freed when it is released.
    #[test]
    fn a_waiting_order_at_the_account_cap_still_rests_on_release() {
        let mut h = capped_per_account(BUMP, 10, 2);
        h.limit(0, 1, Sell, 100, 1);
        let (second, _) = h.order(1, 1, Sell, Limit, 101, 1); // account at cap
        let out = h.apply(BUMP + 1, InputBody::Tick);
        assert!(cancelled(&out, second).is_none());
        assert_eq!(h.resting(second), Some(1));
    }

    #[test]
    fn unregistered_accounts_are_rejected_and_known_ones_tracked_on_first_order() {
        // The harness registers accounts 0..=20.
        let mut h = H::plain();
        h.limit(1, 1, Sell, 100, 1);
        let before = h.eng.state().clone();
        let out = h.apply(2, new_order(21, Buy, Limit, 100, 1));
        assert_eq!(rejected(&out), Some(RejectReason::UnknownAccount));
        assert_eq!(h.eng.state(), &before);
        // An account is tracked from its first accepted order, even before
        // it trades.
        h.limit(3, 2, Buy, 90, 1);
        assert_eq!(h.eng.state().accounts.len(), 2);
    }

    // ------------------------------------------------------------ signed orders

    use crate::auth::{MAX_EXPIRY_NS, WINDOW_PAST_NS};
    use crate::test_util::{liquidation, sign_at};
    use crate::{InputBody as B, NewOrder, Sig, Signer, Ts};

    /// A limit order with its own creation time, client order id and
    /// expiry (not the harness defaults). `H::apply` keeps them and signs it.
    fn order_with(
        account: u64,
        side: Side,
        price: u64,
        qty: u64,
        created: u64,
        coid: u64,
        expiry: u64,
    ) -> B {
        match new_order(account, side, Limit, price, qty) {
            B::NewOrder(o, sig) => B::NewOrder(
                NewOrder {
                    creation_ts: Ts(created),
                    client_order_id: coid,
                    expiry_ts: Ts(expiry),
                    ..o
                },
                sig,
            ),
            other => other,
        }
    }

    fn signed_order(ts: u64, coid: u64, account: u64, side: Side, price: u64, qty: u64) -> B {
        sign_at(ts, coid, new_order(account, side, Limit, price, qty))
    }

    #[test]
    fn bad_signature_is_rejected_and_burns_nothing() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        h.limit(10, 2, Buy, 100, 1); // waiting, due 1010
        let good = signed_order(20, 7, 1, Sell, 100, 1);
        let B::NewOrder(o, Sig(mut bytes)) = good else {
            panic!("not an order")
        };
        bytes[0] ^= 1;
        let before = h.eng.state().clone();
        let seen_before = h.eng.seen().len();
        // Rejected before time advances: the due order is not released, and
        // the client order id is not used up.
        let out = h.apply_raw(2_000, B::NewOrder(o, Sig(bytes)));
        assert_eq!(rejected(&out), Some(RejectReason::BadSignature));
        assert_eq!(h.eng.state(), &before);
        assert_eq!(h.eng.seen().len(), seen_before);
        // The genuine order with the same id still goes through.
        let out = h.apply_raw(2_000, signed_order(2_000, 7, 1, Sell, 100, 1));
        assert!(matches!(out.as_slice(), [OutputEvent::Released { .. }, ..]));
        assert!(out
            .iter()
            .any(|e| matches!(e, OutputEvent::Accepted { .. })));
    }

    #[test]
    fn a_signed_order_counts_once_even_if_refused_or_rolled_back() {
        let mut c = common::config(0, SelfTradePolicy::default());
        c.max_open_orders = 1;
        c.max_open_orders_per_account = 1;
        let mut h = H::with_config(c);
        // Fill the book; then a post-only cannot rest and is refused.
        h.limit(1, 3, Buy, 50, 1);
        let refused = sign_at(2, 9, new_order(1, Sell, PostOnly, 100, 1));
        let out = h.apply_raw(2, refused);
        assert_eq!(rejected(&out), Some(RejectReason::TooManyOpenOrders));
        // The operator re-sends it once there is room: still refused.
        h.apply(3, h.cancel_of(3, OrderId(0)));
        let out = h.apply_raw(4, refused);
        assert_eq!(rejected(&out), Some(RejectReason::Replayed));
        // An accepted order is not forgotten when its fill is rolled back.
        let o = sign_at(5, 10, new_order(1, Sell, Limit, 100, 1));
        h.apply_raw(5, o);
        let (_, out) = h.order(6, 3, Buy, Ioc, 100, 1);
        let fill = trades(&out)[0].fill;
        let out = h.apply(
            7,
            B::Rollback {
                fill,
                at_fault: crate::Fault::Maker,
            },
        );
        assert!(rejected(&out).is_none());
        let out = h.apply_raw(8, o);
        assert_eq!(rejected(&out), Some(RejectReason::Replayed));
    }

    #[test]
    fn a_signed_cancel_cannot_be_replayed() {
        let mut h = H::plain();
        let a = h.limit(1, 1, Sell, 100, 1);
        let c = sign_at(2, 5, h.cancel_of(1, a));
        assert!(cancelled(&h.apply_raw(2, c), a).is_some());
        // Same cancel again: refused as a replay, not as unknown order.
        assert_eq!(rejected(&h.apply_raw(3, c)), Some(RejectReason::Replayed));
        // A cancel signed by another account's key is not even recorded.
        let b = h.limit(4, 1, Sell, 101, 1);
        let B::Cancel(body, _) = sign_at(5, 6, h.cancel_of(1, b)) else {
            panic!("not a cancel")
        };
        let forged = crate::auth::sign_cancel(&crate::test_keys::account(2), common::DOMAIN, &body);
        assert_eq!(
            rejected(&h.apply_raw(5, B::Cancel(body, forged))),
            Some(RejectReason::BadSignature)
        );
        // The genuine cancel with that id still works.
        assert!(cancelled(&h.apply_raw(6, sign_at(5, 6, h.cancel_of(1, b))), b).is_some());
    }

    #[test]
    fn ids_are_forgotten_only_once_the_window_has_passed() {
        let mut h = H::plain();
        // An IOC, so it is not live later and only the seen-set decides.
        let first = sign_at(0, 1, new_order(1, Sell, Ioc, 100, 1));
        h.apply_raw(0, first);
        // At exactly the window edge the entry is kept, and the old order
        // itself is still inside the window, so it is a replay.
        assert_eq!(
            rejected(&h.apply_raw(WINDOW_PAST_NS, first)),
            Some(RejectReason::Replayed)
        );
        // One ns later the old order is outside the window and the id is
        // free for a new order (new creation time, new signature).
        assert_eq!(
            rejected(&h.apply_raw(WINDOW_PAST_NS + 1, first)),
            Some(RejectReason::OutsideWindow)
        );
        let again = sign_at(WINDOW_PAST_NS + 1, 1, new_order(1, Sell, Limit, 101, 1));
        let out = h.apply_raw(WINDOW_PAST_NS + 1, again);
        assert!(matches!(out.as_slice(), [OutputEvent::Accepted { .. }, ..]));
    }

    /// The account's orders, the liquidator's orders for it and its cancels
    /// each have their own quota, so a full order stream never blocks a cancel.
    #[test]
    fn each_stream_has_its_own_quota() {
        let mut c = common::config(0, SelfTradePolicy::default());
        c.max_recent_orders_per_key = 2;
        let mut h = H::with_config(c);
        h.limit(1, 1, Sell, 200, 1);
        h.limit(2, 1, Sell, 201, 1);
        let refused = sign_at(3, 50, new_order(1, Sell, Limit, 202, 1));
        let out = h.apply_raw(3, refused);
        assert_eq!(rejected(&out), Some(RejectReason::TooManyRecentOrders));
        // A cancel still goes through.
        let out = h.apply(4, h.cancel_of(1, OrderId(0)));
        assert_eq!(
            cancelled(&out, OrderId(0)),
            Some((1, CancelReason::UserCancel))
        );
        // Other accounts, and the liquidator for account 1, are unaffected.
        h.limit(5, 2, Buy, 100, 1);
        let out = h.apply(6, liquidation(1, Sell, 100, 1));
        assert!(out
            .iter()
            .any(|e| matches!(e, OutputEvent::Accepted { .. })));
        // After the window the quota is free again, but the refused order
        // stays refused while it is in the window: the refusal is final.
        let later = 3 + WINDOW_PAST_NS;
        assert_eq!(
            rejected(&h.apply_raw(later, refused)),
            Some(RejectReason::TooManyRecentOrders)
        );
        h.limit(later, 1, Sell, 202, 1);
        assert_eq!(h.eng.state().book.account_len(AccountId(1)), 2);
    }

    #[test]
    fn expired_maker_is_cancelled_when_reached_and_matching_goes_on() {
        let mut h = H::plain();
        let old = order_with(1, Sell, 100, 2, 1, 1, 50);
        h.apply(1, old);
        let old_id = OrderId(0);
        let live = h.limit(2, 2, Sell, 101, 2);
        // Before expiry the maker trades.
        let (_, out) = h.order(10, 3, Buy, Limit, 100, 1);
        assert_eq!(fills(&out), vec![(old_id, 100, 1)]);
        // At its expiry time it no longer may: matching cancels it and goes
        // on to the next maker.
        let (_, out) = h.order(50, 3, Buy, Limit, 101, 2);
        assert_eq!(cancelled(&out, old_id), Some((1, CancelReason::Expired)));
        assert_eq!(fills(&out), vec![(live, 101, 2)]);
    }

    /// An expired maker does not make a post-only order cross; a live maker
    /// behind it does.
    #[test]
    fn expired_maker_does_not_block_a_post_only_but_a_live_one_does() {
        let mut h = H::plain();
        h.apply(1, order_with(1, Sell, 100, 1, 1, 1, 50)); // id 0
        let live = h.limit(2, 3, Sell, 101, 1);
        // Crossing the live maker too: refused, with no effect.
        let before = h.eng.state().clone();
        let out = h.apply(60, new_order(2, Buy, PostOnly, 101, 1));
        assert_eq!(rejected(&out), Some(RejectReason::PostOnlyWouldCross));
        assert_eq!(h.eng.state(), &before);
        // Crossing only the expired maker: accepted; matching cancels the
        // maker, nothing trades, and the order rests.
        let (id, out) = h.order(61, 2, Buy, PostOnly, 100, 1);
        assert_eq!(
            cancelled(&out, OrderId(0)),
            Some((1, CancelReason::Expired))
        );
        assert!(trades(&out).is_empty());
        assert_eq!(h.resting(id), Some(1));
        assert_eq!(h.resting(live), Some(1));
    }

    /// Expiry is inclusive: an order is void at `expiry_ts` itself, both
    /// when it is released and when matching reaches it as a maker.
    #[test]
    fn expiry_boundaries() {
        // Released exactly at its expiry: cancelled.
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        h.limit(0, 1, Sell, 100, 2);
        h.apply(BUMP, B::Tick);
        h.apply(BUMP, order_with(2, Buy, 100, 1, BUMP, 1, 2 * BUMP));
        let out = h.apply(3 * BUMP, B::Tick);
        assert_eq!(
            cancelled(&out, OrderId(2)),
            Some((1, CancelReason::Expired))
        );
        // One ns later: it trades at release.
        h.apply(
            3 * BUMP,
            order_with(2, Buy, 100, 1, 3 * BUMP, 2, 4 * BUMP + 1),
        );
        let out = h.apply(5 * BUMP, B::Tick);
        assert_eq!(fills(&out), vec![(OrderId(0), 100, 1)]);
        // A maker reached one ns before its expiry trades.
        let mut h = H::plain();
        h.apply(1, order_with(1, Sell, 100, 2, 1, 1, 50));
        let (_, out) = h.order(49, 3, Buy, Limit, 100, 1);
        assert_eq!(fills(&out), vec![(OrderId(0), 100, 1)]);
    }

    #[test]
    fn waiting_order_that_expires_before_release_is_cancelled() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        h.limit(0, 1, Sell, 100, 1);
        h.apply(BUMP, B::Tick); // the maker rests
        h.apply(
            BUMP + 1,
            order_with(2, Buy, 100, 1, BUMP + 1, 1, BUMP + 500),
        );
        let out = h.apply(3 * BUMP, B::Tick);
        let id = OrderId(2);
        assert_eq!(cancelled(&out, id), Some((1, CancelReason::Expired)));
        assert!(trades(&out).is_empty());
        assert!(h.eng.state().delayed.is_empty());
    }

    #[test]
    fn liquidator_has_its_own_slot_that_the_account_cannot_cancel() {
        let mut h = H::new(BUMP, SelfTradePolicy::default());
        // Account 1 goes long 1.
        h.limit(0, 2, Sell, 100, 1);
        h.apply(BUMP, B::Tick);
        h.order(BUMP, 1, Buy, Limit, 100, 1);
        h.apply(2 * BUMP, B::Tick);
        assert_eq!(h.position(1), 1);
        // A buyer that will be resting when the liquidation is released.
        h.limit(2 * BUMP, 3, Buy, 95, 1);
        // The account holds its own reduce-only slot with an order that
        // cannot trade ...
        let (own, _) = h.order(2 * BUMP, 1, Sell, ReduceOnlyIoc, 500, 1);
        let (_, out) = h.order(2 * BUMP, 1, Sell, ReduceOnlyIoc, 500, 1);
        assert_eq!(rejected(&out), Some(RejectReason::ReduceOnlyPending));
        // ... but the liquidator's order still gets in ...
        let liq = OrderId(h.eng.next_input_seq());
        let out = h.apply(2 * BUMP + 1, liquidation(1, Sell, 90, 1));
        assert!(out
            .iter()
            .any(|e| matches!(e, OutputEvent::Delayed { order, .. } if *order == liq)));
        // ... its slot is one per account too ...
        let out = h.apply(2 * BUMP + 2, liquidation(1, Sell, 90, 1));
        assert_eq!(rejected(&out), Some(RejectReason::ReduceOnlyPending));
        // ... and the account can cancel its own order but not the
        // liquidator's, whose client order id names nothing.
        assert!(cancelled(&h.apply(2 * BUMP + 3, h.cancel_of(1, own)), own).is_some());
        assert_eq!(
            rejected(&h.apply(2 * BUMP + 4, h.cancel_of(1, liq))),
            Some(RejectReason::UnknownOrder)
        );
        // The liquidation fills against the buyer at release.
        let out = h.apply(4 * BUMP, B::Tick);
        assert!(trades(&out)
            .iter()
            .any(|t| t.taker_order == liq && t.price.0 == 95));
        assert_eq!(h.position(1), 0);
    }

    #[test]
    fn liquidator_may_sign_only_reduce_only_orders() {
        let mut h = H::plain();
        let out = h.apply(
            1,
            match new_order(1, Buy, Limit, 100, 1) {
                B::NewOrder(o, s) => B::NewOrder(
                    NewOrder {
                        signer: Signer::Liquidator,
                        ..o
                    },
                    s,
                ),
                other => other,
            },
        );
        assert_eq!(rejected(&out), Some(RejectReason::LiquidatorNotReduceOnly));
    }

    #[test]
    fn order_lifetime_is_bounded() {
        let mut h = H::plain();
        let too_long = order_with(1, Buy, 100, 1, 10, 1, 10 + MAX_EXPIRY_NS + 1);
        assert_eq!(
            rejected(&h.apply(10, too_long)),
            Some(RejectReason::BadExpiry)
        );
        let past = order_with(1, Buy, 100, 1, 10, 2, 20);
        assert_eq!(rejected(&h.apply(20, past)), Some(RejectReason::Expired));
    }

    // ------------------------------------------------------------ check step

    /// A `Checked` from an engine with other keys is checked again, so an
    /// order signed for one registry is refused by the other.
    #[test]
    fn checked_input_from_another_header_is_checked_again() {
        let config = common::config(0, SelfTradePolicy::default());
        let mine = Engine::new(&common::header(config));
        let mut raw = common::raw_header(config);
        raw.accounts.insert(
            AccountId(1),
            crate::test_keys::account(99).verifying_key().to_bytes(),
        );
        let theirs = Engine::new(&raw.validate().unwrap());
        let ev = crate::InputEvent {
            ts: Ts(1),
            body: signed_order(1, 1, 1, Buy, 100, 1),
        };
        let (mut a, mut b, mut out) = (theirs.clone(), theirs, Vec::new());
        a.apply_checked(&mine.check(&ev), &mut out);
        let events: Vec<_> = out.iter().map(|r| r.event).collect();
        assert_eq!(rejected(&events), Some(RejectReason::BadSignature));
        let mut direct = Vec::new();
        b.apply(&ev, &mut direct);
        assert_eq!(out, direct);
        assert_eq!(a.state(), b.state());
    }

    /// With the same header, `apply_checked` of a `check` made before any
    /// input gives what `apply` gives.
    #[test]
    fn checked_inputs_from_a_fresh_engine_apply_like_apply() {
        let config = common::config(5, SelfTradePolicy::default());
        let checker = common::engine(config);
        let (mut a, mut b) = (common::engine(config), common::engine(config));
        let evs: Vec<_> = [
            (1, signed_order(1, 1, 1, Sell, 100, 2)),
            (9, signed_order(9, 2, 2, Buy, 100, 1)),
            (9, signed_order(9, 2, 2, Buy, 100, 1)),
            (20, order_with(3, Buy, 100, 1, 10, 3, 15)),
            (30, B::Checkpoint),
        ]
        .map(|(ts, body)| crate::InputEvent { ts: Ts(ts), body })
        .into();
        let checked: Vec<_> = evs.iter().map(|e| checker.check(e)).collect();
        let (mut x, mut y) = (Vec::new(), Vec::new());
        for (e, c) in evs.iter().zip(&checked) {
            a.apply(e, &mut x);
            b.apply_checked(c, &mut y);
        }
        assert_eq!(x, y);
        assert_eq!(a.state(), b.state());
        assert_eq!(a.seen(), b.seen());
    }
}
