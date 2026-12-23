//! The book, the waiting orders, the accounts and the pending fills, plus
//! derived counts for the caps.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;

use crate::book::Book;
use crate::event::NewOrder;
use crate::types::{AccountId, FillId, OrderId, OrderKind, Price, Qty, Side, Signer, Ts};

/// One account's holdings: a signed position in lots and a quote balance
/// in tick·lot units (price × qty), live and settled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// Long is positive, short is negative. Every Confirmed fill not
    /// rolled back.
    pub position: i128,
    /// Quote units received minus quote units paid, as `position`.
    pub quote: i128,
    /// `position` from Finalized fills only.
    pub settled_position: i128,
    /// `quote` from Finalized fills only.
    pub settled_quote: i128,
}

/// A Confirmed fill, neither finalized nor rolled back yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingFill {
    /// The first fill of the matching pass that made it, which names the
    /// match.
    pub first_fill: FillId,
    /// When it matched.
    pub matched_ts: Ts,
    /// The resting order.
    pub maker_order: OrderId,
    /// The maker's account.
    pub maker_account: AccountId,
    /// The incoming order.
    pub taker_order: OrderId,
    /// The taker's order as submitted, for matching again after a revert.
    pub taker: NewOrder,
    /// The maker's price.
    pub price: Price,
    /// Lots traded.
    pub qty: Qty,
}

impl PendingFill {
    /// The buying and selling accounts.
    #[must_use]
    pub fn buyer_seller(&self) -> (AccountId, AccountId) {
        match self.taker.side {
            Side::Buy => (self.taker.account, self.maker_account),
            Side::Sell => (self.maker_account, self.taker.account),
        }
    }
}

/// Which pair of balances a transfer moves.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ledger {
    Live,
    Settled,
}

/// An order waiting out the speed bump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelayedOrder {
    /// The order as submitted.
    pub order: NewOrder,
    /// First time it may match: arrival `ts` + speed bump.
    pub release_ts: Ts,
}

/// Which per-account limit an order falls under. Only `Account` and `Ioc`
/// orders count toward `max_open_orders`.
pub(crate) enum Slot {
    /// `max_open_orders_per_account`, with the account's resting orders.
    Account,
    /// The account's waiting IOCs, counted apart under the same limit.
    Ioc,
    /// One waiting per (account, signer), outside every cap.
    ReduceOnly,
}

/// No wildcard arm: a new order kind must choose its limit.
pub(crate) fn slot(kind: OrderKind) -> Slot {
    match kind {
        // A post-only order never waits, but the same limit gates it.
        OrderKind::Limit | OrderKind::PostOnly => Slot::Account,
        OrderKind::Ioc => Slot::Ioc,
        OrderKind::ReduceOnlyIoc => Slot::ReduceOnly,
    }
}

fn add_one<K: Ord>(counts: &mut BTreeMap<K, u64>, key: K) {
    let n = counts.entry(key).or_insert(0);
    *n = n.saturating_add(1);
}

/// Keeps no zero entries.
fn sub_one<K: Ord>(counts: &mut BTreeMap<K, u64>, key: &K) {
    if let Some(n) = counts.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            counts.remove(key);
        }
    }
}

/// Keys written beyond the live entries before a record gives up.
pub(crate) const CHANGED_SLACK: usize = 4096;

/// The keys written since the last `take`, or `all` once there were more
/// than the live entries plus `CHANGED_SLACK`.
#[derive(Clone, Debug)]
struct Changed<K> {
    keys: BTreeSet<K>,
    all: bool,
}

impl<K> Default for Changed<K> {
    fn default() -> Self {
        Changed {
            keys: BTreeSet::new(),
            all: false,
        }
    }
}

impl<K: Ord> Changed<K> {
    fn record(&mut self, k: K, live: usize) {
        if self.all {
            return;
        }
        self.keys.insert(k);
        if self.keys.len() > live.saturating_add(CHANGED_SLACK) {
            self.keys.clear();
            self.all = true;
        }
    }

    /// The keys, or `None` if every entry may have changed.
    fn take(&mut self) -> Option<BTreeSet<K>> {
        let keys = std::mem::take(&mut self.keys);
        (!std::mem::take(&mut self.all)).then_some(keys)
    }
}

/// A map that remembers which keys were written since the last
/// `take_changed`. Reads go through `Deref`.
#[derive(Clone, Debug)]
pub struct Tracked<K, V> {
    map: BTreeMap<K, V>,
    changed: Changed<K>,
}

impl<K, V> Default for Tracked<K, V> {
    fn default() -> Self {
        Tracked {
            map: BTreeMap::new(),
            changed: Changed::default(),
        }
    }
}

/// Equal if the maps are; the changed keys are not compared.
impl<K: PartialEq, V: PartialEq> PartialEq for Tracked<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl<K: Eq, V: Eq> Eq for Tracked<K, V> {}

impl<K, V> Deref for Tracked<K, V> {
    type Target = BTreeMap<K, V>;
    fn deref(&self) -> &BTreeMap<K, V> {
        &self.map
    }
}

impl<'a, K, V> IntoIterator for &'a Tracked<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = std::collections::btree_map::Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl<K: Ord + Copy, V> Tracked<K, V> {
    pub(crate) fn insert(&mut self, k: K, v: V) -> Option<V> {
        self.changed.record(k, self.map.len());
        self.map.insert(k, v)
    }

    pub(crate) fn remove(&mut self, k: &K) -> Option<V> {
        self.changed.record(*k, self.map.len());
        self.map.remove(k)
    }

    pub(crate) fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.changed.record(*k, self.map.len());
        self.map.get_mut(k)
    }

    pub(crate) fn get_or_default(&mut self, k: K) -> &mut V
    where
        V: Default,
    {
        self.changed.record(k, self.map.len());
        self.map.entry(k).or_default()
    }

    /// The keys written since the last call, or `None` if there were too
    /// many to keep.
    pub(crate) fn take_changed(&mut self) -> Option<BTreeSet<K>> {
        self.changed.take()
    }
}

/// A set that remembers which keys were inserted or removed since the
/// last `take_changed`. Reads go through `Deref`.
#[derive(Clone, Debug)]
pub struct TrackedSet<K> {
    set: BTreeSet<K>,
    changed: Changed<K>,
}

impl<K> Default for TrackedSet<K> {
    fn default() -> Self {
        TrackedSet {
            set: BTreeSet::new(),
            changed: Changed::default(),
        }
    }
}

/// Equal if the sets are; the changed keys are not compared.
impl<K: PartialEq> PartialEq for TrackedSet<K> {
    fn eq(&self, other: &Self) -> bool {
        self.set == other.set
    }
}

impl<K: Eq> Eq for TrackedSet<K> {}

impl<K> Deref for TrackedSet<K> {
    type Target = BTreeSet<K>;
    fn deref(&self) -> &BTreeSet<K> {
        &self.set
    }
}

impl<'a, K> IntoIterator for &'a TrackedSet<K> {
    type Item = &'a K;
    type IntoIter = std::collections::btree_set::Iter<'a, K>;
    fn into_iter(self) -> Self::IntoIter {
        self.set.iter()
    }
}

impl<K: Ord + Copy> TrackedSet<K> {
    pub(crate) fn insert(&mut self, k: K) -> bool {
        self.changed.record(k, self.set.len());
        self.set.insert(k)
    }

    pub(crate) fn remove(&mut self, k: &K) -> bool {
        self.changed.record(*k, self.set.len());
        self.set.remove(k)
    }

    /// The keys written since the last call, or `None` if there were too
    /// many to keep.
    pub(crate) fn take_changed(&mut self) -> Option<BTreeSet<K>> {
        self.changed.take()
    }
}

/// The book, waiting orders, accounts and pending fills.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Resting orders.
    pub book: Book,
    /// Orders waiting out the speed bump, by id; id order is release order.
    pub delayed: Tracked<OrderId, DelayedOrder>,
    /// Every registered account with at least one accepted order.
    pub accounts: Tracked<AccountId, Account>,
    /// Fills neither finalized nor rolled back; ids follow match time.
    pub pending: Tracked<FillId, PendingFill>,
    /// Per taker order with pending fills: its fills reverted with the
    /// maker at fault since its last finalized fill. No zero entries.
    pub reverts: Tracked<OrderId, u64>,
    /// Taker orders cancelled while they still have pending fills.
    pub ended: TrackedSet<OrderId>,
    /// Pending fills per taker order, derived from `pending`.
    taker_pending: BTreeMap<OrderId, u64>,
    /// Waiting `Slot::Account` orders per account. The four fields below are
    /// derived from `delayed`, kept in step by `add_waiting` and `remove_waiting`.
    waiting_capped: BTreeMap<AccountId, u64>,
    /// Waiting IOCs per account.
    waiting_ioc: BTreeMap<AccountId, u64>,
    /// (account, signer) pairs with a reduce-only order waiting.
    ro_waiting: BTreeSet<(AccountId, Signer)>,
    /// Waiting orders the account signed, by client order id.
    waiting_by_client: BTreeMap<(AccountId, u64), OrderId>,
}

impl State {
    pub(crate) fn add_waiting(&mut self, id: OrderId, d: DelayedOrder) {
        let account = d.order.account;
        if d.order.signer == Signer::Account {
            self.waiting_by_client
                .insert((account, d.order.client_order_id), id);
        }
        match slot(d.order.kind) {
            Slot::Account => add_one(&mut self.waiting_capped, account),
            Slot::Ioc => add_one(&mut self.waiting_ioc, account),
            Slot::ReduceOnly => {
                self.ro_waiting.insert((account, d.order.signer));
            }
        }
        self.delayed.insert(id, d);
    }

    pub(crate) fn add_pending(&mut self, fill: FillId, p: PendingFill) {
        add_one(&mut self.taker_pending, p.taker_order);
        self.pending.insert(fill, p);
    }

    /// Also drops the taker's revert count and ended mark once it has no
    /// pending fill.
    pub(crate) fn remove_pending(&mut self, fill: FillId) -> Option<PendingFill> {
        let p = self.pending.remove(&fill)?;
        sub_one(&mut self.taker_pending, &p.taker_order);
        self.prune_reverts(p.taker_order);
        Some(p)
    }

    pub(crate) fn has_taker_fills(&self, order: OrderId) -> bool {
        self.taker_pending.contains_key(&order)
    }

    pub(crate) fn prune_reverts(&mut self, taker: OrderId) {
        if !self.taker_pending.contains_key(&taker) {
            self.reverts.remove(&taker);
            self.ended.remove(&taker);
        }
    }

    /// Moves one fill's lots and notional between buyer and seller on
    /// `ledger`, or back if `undo`. `None`, changing nothing, on overflow.
    pub(crate) fn transfer(&mut self, p: &PendingFill, ledger: Ledger, undo: bool) -> Option<()> {
        let (buyer, seller) = p.buyer_seller();
        if buyer == seller {
            // Self-trade under `Allow`: nothing changes hands.
            return Some(());
        }
        let notional = u128::from(p.price.0).checked_mul(u128::from(p.qty.0))?;
        let notional = i128::try_from(notional).ok()?;
        let lots = i128::from(p.qty.0);
        let (lots, notional) = if undo {
            (lots.checked_neg()?, notional.checked_neg()?)
        } else {
            (lots, notional)
        };
        let b = self.accounts.get(&buyer).copied().unwrap_or_default();
        let s = self.accounts.get(&seller).copied().unwrap_or_default();
        let (b, s) = match ledger {
            Ledger::Live => (
                Account {
                    position: b.position.checked_add(lots)?,
                    quote: b.quote.checked_sub(notional)?,
                    ..b
                },
                Account {
                    position: s.position.checked_sub(lots)?,
                    quote: s.quote.checked_add(notional)?,
                    ..s
                },
            ),
            Ledger::Settled => (
                Account {
                    settled_position: b.settled_position.checked_add(lots)?,
                    settled_quote: b.settled_quote.checked_sub(notional)?,
                    ..b
                },
                Account {
                    settled_position: s.settled_position.checked_sub(lots)?,
                    settled_quote: s.settled_quote.checked_add(notional)?,
                    ..s
                },
            ),
        };
        self.accounts.insert(buyer, b);
        self.accounts.insert(seller, s);
        Some(())
    }

    pub(crate) fn remove_waiting(&mut self, id: OrderId) -> Option<DelayedOrder> {
        let d = self.delayed.remove(&id)?;
        let account = d.order.account;
        if d.order.signer == Signer::Account {
            self.waiting_by_client
                .remove(&(account, d.order.client_order_id));
        }
        match slot(d.order.kind) {
            Slot::Account => sub_one(&mut self.waiting_capped, &account),
            Slot::Ioc => sub_one(&mut self.waiting_ioc, &account),
            Slot::ReduceOnly => {
                self.ro_waiting.remove(&(account, d.order.signer));
            }
        }
        Some(d)
    }

    /// Orders that count toward `max_open_orders`: all resting orders and
    /// the waiting ones that are not reduce-only.
    pub(crate) fn capped_total(&self) -> u64 {
        let waiting = self.delayed.len().saturating_sub(self.ro_waiting.len());
        len_u64(self.book.len().saturating_add(waiting))
    }

    /// The account's live order with this client order id, if it signed
    /// one. Liquidator orders are never found.
    #[must_use]
    pub fn live_order(&self, account: AccountId, client_order_id: u64) -> Option<OrderId> {
        self.book
            .by_client_id(account, client_order_id)
            .or_else(|| {
                self.waiting_by_client
                    .get(&(account, client_order_id))
                    .copied()
            })
    }

    /// The account's resting orders plus its waiting `Slot::Account` orders.
    pub(crate) fn capped_for(&self, account: AccountId) -> u64 {
        let waiting = self.waiting_capped.get(&account).copied().unwrap_or(0);
        self.book.account_len(account).saturating_add(waiting)
    }

    /// The account's waiting IOCs.
    pub(crate) fn iocs_for(&self, account: AccountId) -> u64 {
        self.waiting_ioc.get(&account).copied().unwrap_or(0)
    }

    /// Does this (account, signer) pair have a reduce-only order waiting?
    pub(crate) fn reduce_only_waiting(&self, account: AccountId, signer: Signer) -> bool {
        self.ro_waiting.contains(&(account, signer))
    }

    /// Recounts the derived per-account counts from scratch and compares.
    /// For tests and the auditor, which call it after every event; O(n).
    #[must_use]
    pub fn derived_counts_match(&self) -> bool {
        let mut resting: BTreeMap<AccountId, u64> = BTreeMap::new();
        for (_, o) in self.book.orders() {
            add_one(&mut resting, o.account);
        }
        let mut waiting: BTreeMap<AccountId, u64> = BTreeMap::new();
        let mut ioc: BTreeMap<AccountId, u64> = BTreeMap::new();
        let mut ro = BTreeSet::new();
        let mut ro_count = 0usize;
        let mut by_client = BTreeMap::new();
        for (id, d) in &self.delayed {
            if d.order.signer == Signer::Account {
                by_client.insert((d.order.account, d.order.client_order_id), *id);
            }
            match slot(d.order.kind) {
                Slot::Account => add_one(&mut waiting, d.order.account),
                Slot::Ioc => add_one(&mut ioc, d.order.account),
                Slot::ReduceOnly => {
                    ro.insert((d.order.account, d.order.signer));
                    ro_count = ro_count.saturating_add(1);
                }
            }
        }
        let book_ok = resting.iter().all(|(a, n)| self.book.account_len(*a) == *n)
            && resting.values().sum::<u64>() == len_u64(self.book.len())
            && self.book.indexes_match();
        // A client order id names at most one live order of its account.
        let account_signed = self
            .delayed
            .values()
            .filter(|d| d.order.signer == Signer::Account)
            .count();
        let unique = by_client.len() == account_signed
            && by_client
                .keys()
                .all(|(a, c)| self.book.by_client_id(*a, *c).is_none());
        let mut taker_pending = BTreeMap::new();
        for p in self.pending.values() {
            add_one(&mut taker_pending, p.taker_order);
        }
        let reverts_ok = self
            .reverts
            .iter()
            .all(|(t, n)| *n > 0 && taker_pending.contains_key(t));
        let ended_ok = self.ended.iter().all(|t| {
            taker_pending.contains_key(t)
                && self.book.order(*t).is_none()
                && !self.reverts.contains_key(t)
        });
        book_ok
            && taker_pending == self.taker_pending
            && reverts_ok
            && ended_ok
            && waiting == self.waiting_capped
            && ioc == self.waiting_ioc
            && ro == self.ro_waiting
            && ro_count == ro.len()
            && by_client == self.waiting_by_client
            && unique
    }
}

/// A collection length as `u64`, saturating (lengths never reach 2^64).
pub(crate) fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn a_change_record_gives_up_past_the_live_entries_plus_slack() {
        let mut m: Tracked<u64, u64> = Tracked::default();
        m.insert(0, 0);
        assert_eq!(m.take_changed(), Some(BTreeSet::from([0])));
        assert_eq!(m.take_changed(), Some(BTreeSet::new()));
        // Keys written then removed count until the record is taken; one
        // live entry allows one more.
        let slack = CHANGED_SLACK as u64;
        for k in 1..=slack + 2 {
            m.insert(k, k);
            m.remove(&k);
        }
        assert_eq!(m.take_changed(), None);
        // Writing to one key over and over keeps one key.
        for v in 0..1000 {
            m.insert(1, v);
        }
        assert_eq!(m.take_changed(), Some(BTreeSet::from([1])));
        let mut s: TrackedSet<u64> = TrackedSet::default();
        for k in 0..=slack {
            s.insert(k);
            s.remove(&k);
        }
        assert_eq!(s.take_changed(), None);
        assert_eq!(s.take_changed(), Some(BTreeSet::new()));
    }
}
