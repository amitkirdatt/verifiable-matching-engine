//! The order book: resting orders by price, then time priority.

use std::collections::{BTreeMap, BTreeSet};

use crate::state::Tracked;
use crate::types::{AccountId, OrderId, Price, Qty, Side, Ts};

/// An order resting on the book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestingOrder {
    /// Owner.
    pub account: AccountId,
    /// Side.
    pub side: Side,
    /// Limit price; every fill against this order is at this price.
    pub price: Price,
    /// Lots left, always at least 1 while resting.
    pub remaining: Qty,
    /// Assigned when the order entered the book; lower trades first.
    pub priority: u64,
    /// From the signed order. From this time on, matching cancels the order
    /// instead of filling it.
    pub expiry_ts: Ts,
    /// From the signed order; unique among the account's live orders.
    pub client_order_id: u64,
}

/// Sort key: best price first, then lowest priority. Bids store the bitwise
/// complement of the price, so ascending keys are descending prices.
type Key = (u64, u64);

fn key(side: Side, price: Price, priority: u64) -> Key {
    match side {
        Side::Buy => (!price.0, priority),
        Side::Sell => (price.0, priority),
    }
}

/// Both sides of one market's book.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Book {
    bids: BTreeMap<Key, OrderId>,
    asks: BTreeMap<Key, OrderId>,
    orders: Tracked<OrderId, RestingOrder>,
    /// Resting orders per account, kept in step with `orders`. No zero entries.
    per_account: BTreeMap<AccountId, u64>,
    /// Resting orders by (account, client order id).
    by_client: BTreeMap<(AccountId, u64), OrderId>,
}

impl Book {
    fn side(&self, side: Side) -> &BTreeMap<Key, OrderId> {
        match side {
            Side::Buy => &self.bids,
            Side::Sell => &self.asks,
        }
    }

    fn side_mut(&mut self, side: Side) -> &mut BTreeMap<Key, OrderId> {
        match side {
            Side::Buy => &mut self.bids,
            Side::Sell => &mut self.asks,
        }
    }

    /// Number of resting orders.
    #[must_use]
    pub fn len(&self) -> usize {
        self.orders.len()
    }

    /// True if no orders rest on either side.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.orders.is_empty()
    }

    /// The resting order with this id, if any.
    #[must_use]
    pub fn order(&self, id: OrderId) -> Option<&RestingOrder> {
        self.orders.get(&id)
    }

    /// Every resting order, by id.
    pub fn orders(&self) -> impl Iterator<Item = (OrderId, &RestingOrder)> {
        self.orders.iter().map(|(id, o)| (*id, o))
    }

    /// Number of orders `account` has resting.
    #[must_use]
    pub fn account_len(&self, account: AccountId) -> u64 {
        self.per_account.get(&account).copied().unwrap_or(0)
    }

    /// The account's resting order with this client order id, if any.
    #[must_use]
    pub fn by_client_id(&self, account: AccountId, client_order_id: u64) -> Option<OrderId> {
        self.by_client.get(&(account, client_order_id)).copied()
    }

    /// The orders on `side` in the order they trade: best price, then
    /// lowest priority.
    pub fn side_orders(&self, side: Side) -> impl Iterator<Item = (OrderId, &RestingOrder)> {
        self.side(side)
            .values()
            .filter_map(|id| self.orders.get(id).map(|o| (*id, o)))
    }

    /// Recomputes both sides, the per-account counts and the client id
    /// index from `orders` and compares. For tests and the auditor; O(n).
    #[must_use]
    pub fn indexes_match(&self) -> bool {
        let mut bids = BTreeMap::new();
        let mut asks = BTreeMap::new();
        let mut per_account: BTreeMap<AccountId, u64> = BTreeMap::new();
        let mut by_client = BTreeMap::new();
        for (id, o) in &self.orders {
            let side = match o.side {
                Side::Buy => &mut bids,
                Side::Sell => &mut asks,
            };
            side.insert(key(o.side, o.price, o.priority), *id);
            let n = per_account.entry(o.account).or_insert(0);
            *n = n.saturating_add(1);
            by_client.insert((o.account, o.client_order_id), *id);
        }
        bids == self.bids
            && asks == self.asks
            && per_account == self.per_account
            && by_client == self.by_client
            && by_client.len() == self.orders.len()
    }

    /// The order that trades next on `side`: best price, then lowest priority.
    #[must_use]
    pub fn best(&self, side: Side) -> Option<(OrderId, RestingOrder)> {
        let (_, id) = self.side(side).first_key_value()?;
        self.orders.get(id).map(|o| (*id, *o))
    }

    /// Best price on `side`, if the side is not empty.
    #[must_use]
    pub fn best_price(&self, side: Side) -> Option<Price> {
        self.best(side).map(|(_, o)| o.price)
    }

    /// Adds an order. The caller guarantees `id` and `priority` are unique.
    pub(crate) fn insert(&mut self, id: OrderId, order: RestingOrder) {
        self.side_mut(order.side)
            .insert(key(order.side, order.price, order.priority), id);
        self.orders.insert(id, order);
        let n = self.per_account.entry(order.account).or_insert(0);
        *n = n.saturating_add(1);
        self.by_client
            .insert((order.account, order.client_order_id), id);
    }

    /// Removes an order and returns it.
    pub(crate) fn remove(&mut self, id: OrderId) -> Option<RestingOrder> {
        let order = self.orders.remove(&id)?;
        self.side_mut(order.side)
            .remove(&key(order.side, order.price, order.priority));
        if let Some(n) = self.per_account.get_mut(&order.account) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_account.remove(&order.account);
            }
        }
        self.by_client
            .remove(&(order.account, order.client_order_id));
        Some(order)
    }

    /// Ids of orders added, changed or removed since the last call.
    pub(crate) fn take_changed(&mut self) -> Option<BTreeSet<OrderId>> {
        self.orders.take_changed()
    }

    /// Takes `qty` lots off a resting order, removing it when none are left.
    /// `qty` never exceeds its remaining lots.
    pub(crate) fn fill(&mut self, id: OrderId, qty: Qty) {
        let emptied = match self.orders.get_mut(&id) {
            Some(o) => {
                debug_assert!(qty <= o.remaining, "fill larger than order");
                o.remaining = Qty(o.remaining.0.saturating_sub(qty.0));
                o.remaining.0 == 0
            }
            None => {
                debug_assert!(false, "fill of an order not on the book");
                false
            }
        };
        if emptied {
            self.remove(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(account: u64, side: Side, price: u64, qty: u64, priority: u64) -> RestingOrder {
        RestingOrder {
            account: AccountId(account),
            side,
            price: Price(price),
            remaining: Qty(qty),
            priority,
            expiry_ts: Ts(u64::MAX),
            client_order_id: priority,
        }
    }

    /// The per-account count and client id index follow every change and
    /// leave no stale entries, so books with the same orders compare equal.
    #[test]
    fn per_account_count_follows_every_change() {
        let mut b = Book::default();
        b.insert(OrderId(1), order(7, Side::Sell, 100, 2, 0));
        b.insert(OrderId(2), order(7, Side::Sell, 101, 1, 1));
        b.insert(OrderId(3), order(8, Side::Buy, 90, 1, 2));
        assert_eq!(b.account_len(AccountId(7)), 2);
        assert_eq!(b.account_len(AccountId(8)), 1);
        assert_eq!(b.by_client_id(AccountId(7), 0), Some(OrderId(1)));
        assert_eq!(b.by_client_id(AccountId(8), 0), None);
        assert!(b.indexes_match());
        let asks: Vec<_> = b.side_orders(Side::Sell).map(|(id, _)| id).collect();
        assert_eq!(asks, [OrderId(1), OrderId(2)]);
        b.fill(OrderId(1), Qty(1)); // partial: still resting
        assert_eq!(b.account_len(AccountId(7)), 2);
        assert_eq!(b.by_client_id(AccountId(7), 0), Some(OrderId(1)));
        b.fill(OrderId(1), Qty(1)); // emptied: removed
        assert_eq!(b.account_len(AccountId(7)), 1);
        assert_eq!(b.by_client_id(AccountId(7), 0), None);
        assert!(b.indexes_match());
        b.remove(OrderId(2));
        b.remove(OrderId(3));
        assert_eq!(b.account_len(AccountId(7)), 0);
        assert_eq!(b, Book::default());
    }
}
