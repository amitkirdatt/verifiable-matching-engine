//! Shared helpers for unit tests.

use std::collections::BTreeMap;

use crate::auth::{sign_cancel, sign_order, Domain, Header, ValidHeader, MAX_EXPIRY_NS};
use crate::{
    test_keys, AccountId, CancelOrder, Config, Engine, InputBody, InputEvent, NewOrder, OrderId,
    OrderKind, OutputEvent, Price, Qty, SelfTradePolicy, Side, Sig, Signer, Trade, Ts,
};

/// The signing domain every unit test uses.
pub const DOMAIN: Domain = Domain {
    deployment_id: 1,
    market_id: 1,
};

/// Accounts 0..=20 are registered with their test keys.
pub fn raw_header(config: Config) -> Header {
    let accounts: Vec<u64> = (0..=20).collect();
    test_keys::header(config, DOMAIN, &accounts)
}

/// The same header, validated.
pub fn header(config: Config) -> ValidHeader {
    raw_header(config).validate().unwrap()
}

pub fn engine(config: Config) -> Engine {
    Engine::new(&header(config))
}

pub fn config(speed_bump_ns: u64, self_trade: SelfTradePolicy) -> Config {
    Config {
        max_price: Price(1_000),
        max_qty: Qty(1_000),
        speed_bump_ns,
        self_trade,
        max_open_orders: 1_000,
        max_pending_fills: 1_000,
        max_reverts: 3,
        max_open_orders_per_account: 1_000,
        max_recent_orders_per_key: 1_000,
    }
}

/// An unsigned order with placeholder signing fields (all zero), signed by
/// the account's own key. `sign_at` fills them in; `H::apply` calls it.
pub fn new_order(account: u64, side: Side, kind: OrderKind, price: u64, qty: u64) -> InputBody {
    InputBody::NewOrder(
        NewOrder {
            account: AccountId(account),
            signer: Signer::Account,
            side,
            kind,
            price: Price(price),
            qty: Qty(qty),
            creation_ts: Ts(0),
            client_order_id: 0,
            expiry_ts: Ts(0),
        },
        Sig([0; 64]),
    )
}

/// The same order, signed by the liquidator.
pub fn liquidation(account: u64, side: Side, price: u64, qty: u64) -> InputBody {
    match new_order(account, side, OrderKind::ReduceOnlyIoc, price, qty) {
        InputBody::NewOrder(o, sig) => InputBody::NewOrder(
            NewOrder {
                signer: Signer::Liquidator,
                ..o
            },
            sig,
        ),
        other => other,
    }
}

/// An unsigned cancel of the account's live order with client order id
/// `target`, with placeholder signing fields.
pub fn cancel(account: u64, target: u64) -> InputBody {
    InputBody::Cancel(
        CancelOrder {
            account: AccountId(account),
            target_client_order_id: target,
            creation_ts: Ts(0),
            client_order_id: 0,
        },
        Sig([0; 64]),
    )
}

/// Makes `body` a valid signed input at `ts`: an order without an expiry gets
/// creation time `ts`, id `coid` and the longest expiry; a cancel gets `ts` and `coid`.
pub fn sign_at(ts: u64, coid: u64, body: InputBody) -> InputBody {
    match body {
        InputBody::NewOrder(o, _) => {
            let o = if o.expiry_ts.0 == 0 {
                NewOrder {
                    creation_ts: Ts(ts),
                    client_order_id: coid,
                    expiry_ts: Ts(ts.saturating_add(MAX_EXPIRY_NS)),
                    ..o
                }
            } else {
                o
            };
            let key = match o.signer {
                Signer::Account => test_keys::account(o.account.0),
                Signer::Liquidator => test_keys::liquidator(),
            };
            InputBody::NewOrder(o, sign_order(&key, DOMAIN, &o))
        }
        InputBody::Cancel(c, _) => {
            let c = CancelOrder {
                creation_ts: Ts(ts),
                client_order_id: coid,
                ..c
            };
            let sig = sign_cancel(&test_keys::account(c.account.0), DOMAIN, &c);
            InputBody::Cancel(c, sig)
        }
        other => other,
    }
}

/// Drives an engine one event at a time and checks after every event that
/// the book is not crossed.
pub struct H {
    pub eng: Engine,
    /// Next client order id; each signed input gets a fresh one.
    pub next_coid: u64,
    /// The client order id of every order applied, by its engine id.
    pub coids: BTreeMap<OrderId, u64>,
}

impl H {
    pub fn new(speed_bump_ns: u64, self_trade: SelfTradePolicy) -> H {
        H::with_config(config(speed_bump_ns, self_trade))
    }

    pub fn with_config(config: Config) -> H {
        H {
            eng: engine(config),
            next_coid: 1,
            coids: BTreeMap::new(),
        }
    }

    /// No speed bump, default self-trade policy.
    pub fn plain() -> H {
        H::new(0, SelfTradePolicy::default())
    }

    /// Signs `body` with `sign_at` and applies it.
    pub fn apply(&mut self, ts: u64, body: InputBody) -> Vec<OutputEvent> {
        let coid = self.next_coid;
        self.next_coid = self.next_coid.saturating_add(1);
        self.apply_raw(ts, sign_at(ts, coid, body))
    }

    /// The client order id the order with engine id `id` was signed with.
    pub fn coid(&self, id: OrderId) -> u64 {
        self.coids[&id]
    }

    /// A cancel of order `id` by `account`, by its client order id.
    pub fn cancel_of(&self, account: u64, id: OrderId) -> InputBody {
        cancel(account, self.coid(id))
    }

    /// Applies `body` exactly as given.
    pub fn apply_raw(&mut self, ts: u64, body: InputBody) -> Vec<OutputEvent> {
        if let InputBody::NewOrder(o, _) = body {
            let id = OrderId(self.eng.next_input_seq());
            self.coids.insert(id, o.client_order_id);
        }
        let mut out = Vec::new();
        self.eng.apply(&InputEvent { ts: Ts(ts), body }, &mut out);
        assert_not_crossed(&self.eng);
        assert!(
            self.eng.state().derived_counts_match(),
            "cap counts drifted"
        );
        assert!(self.eng.seen().consistent(), "seen-set drifted");
        out.into_iter().map(|r| r.event).collect()
    }

    /// Places an order and returns its id (the input sequence number).
    pub fn order(
        &mut self,
        ts: u64,
        account: u64,
        side: Side,
        kind: OrderKind,
        price: u64,
        qty: u64,
    ) -> (OrderId, Vec<OutputEvent>) {
        let id = OrderId(self.eng.next_input_seq());
        let out = self.apply(ts, new_order(account, side, kind, price, qty));
        (id, out)
    }

    pub fn limit(&mut self, ts: u64, account: u64, side: Side, price: u64, qty: u64) -> OrderId {
        self.order(ts, account, side, OrderKind::Limit, price, qty)
            .0
    }

    /// A limit order signed with client order id `coid`.
    pub fn limit_with_coid(
        &mut self,
        ts: u64,
        account: u64,
        side: Side,
        price: u64,
        qty: u64,
        coid: u64,
    ) -> OrderId {
        let id = OrderId(self.eng.next_input_seq());
        let body = new_order(account, side, OrderKind::Limit, price, qty);
        self.apply_raw(ts, sign_at(ts, coid, body));
        id
    }

    pub fn position(&self, account: u64) -> i128 {
        self.eng
            .state()
            .accounts
            .get(&AccountId(account))
            .map_or(0, |a| a.position)
    }

    pub fn quote(&self, account: u64) -> i128 {
        self.eng
            .state()
            .accounts
            .get(&AccountId(account))
            .map_or(0, |a| a.quote)
    }

    pub fn resting(&self, id: OrderId) -> Option<u64> {
        self.eng.state().book.order(id).map(|o| o.remaining.0)
    }
}

pub fn trades(events: &[OutputEvent]) -> Vec<Trade> {
    events
        .iter()
        .filter_map(|e| match e {
            OutputEvent::Trade(t) => Some(*t),
            _ => None,
        })
        .collect()
}

/// (maker order, price, qty) of each trade, in order.
pub fn fills(events: &[OutputEvent]) -> Vec<(OrderId, u64, u64)> {
    trades(events)
        .iter()
        .map(|t| (t.maker_order, t.price.0, t.qty.0))
        .collect()
}

pub fn assert_not_crossed(eng: &Engine) {
    let book = &eng.state().book;
    if let (Some(bid), Some(ask)) = (book.best_price(Side::Buy), book.best_price(Side::Sell)) {
        assert!(bid < ask, "crossed book: bid {bid:?} >= ask {ask:?}");
    }
}
