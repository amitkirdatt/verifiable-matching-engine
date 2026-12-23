//! Core value types: prices in ticks, quantities in lots, time in nanoseconds.

/// Declares a fieldless enum with a fixed one-byte wire code per variant,
/// plus `code` / `from_code`.
macro_rules! code_enum {
    ($(#[$m:meta])* $vis:vis enum $name:ident {
        $($(#[$vm:meta])* $var:ident = $code:literal),+ $(,)?
    }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        $vis enum $name { $($(#[$vm])* $var),+ }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$var),+];

            /// The variant's wire code.
            #[must_use]
            pub fn code(self) -> u8 {
                match self { $($name::$var => $code),+ }
            }

            /// The variant for a wire code, or `None` if the code is unknown.
            #[must_use]
            pub fn from_code(c: u8) -> Option<Self> {
                match c { $($code => Some($name::$var),)+ _ => None }
            }
        }
    };
}
pub(crate) use code_enum;

/// Price in integer ticks. Valid order prices are `1..=Config::max_price`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Price(pub u64);

/// Quantity in integer lots. Valid order quantities are `1..=Config::max_qty`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Qty(pub u64);

/// Timestamp in nanoseconds, taken from the input event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ts(pub u64);

/// Order id: the input sequence number of the `NewOrder` that created it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrderId(pub u64);

/// Account id, bound to one public key by the header's registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccountId(pub u64);

/// Fill id, assigned by the engine. Never reused, even after a rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FillId(pub u64);

code_enum! {
    /// Which party of a fill failed to settle it.
    pub enum Fault { Maker = 0, Taker = 1 }
}

code_enum! {
    /// Order side.
    pub enum Side { Buy = 0, Sell = 1 }
}

impl Side {
    /// The other side.
    #[must_use]
    pub fn opposite(self) -> Side {
        match self {
            Side::Buy => Side::Sell,
            Side::Sell => Side::Buy,
        }
    }
}

code_enum! {
    /// Order type. Every type carries a limit price; a "market" order is an
    /// IOC at the worst acceptable price.
    pub enum OrderKind {
        /// Matches what it can, then rests the remainder.
        Limit = 0,
        /// Immediate-or-cancel: matches what it can, cancels the rest.
        Ioc = 1,
        /// IOC that may only shrink the account's position.
        ReduceOnlyIoc = 2,
        /// Rests at once without waiting out the speed bump; refused if it
        /// would trade on arrival.
        PostOnly = 3,
    }
}

code_enum! {
    /// Which key signed an order. The liquidator key may sign only
    /// reduce-only orders, for any account.
    pub enum Signer { Account = 0, Liquidator = 1 }
}

code_enum! {
    /// What happens when a taker meets a resting order of its own account.
    #[derive(Default)]
    pub enum SelfTradePolicy {
        /// Trade anyway (a wash trade). A reduce-only order still cancels
        /// the resting order instead.
        Allow = 0,
        /// Cancel the taker's remainder.
        CancelTaker = 1,
        /// Cancel the resting order and keep matching.
        #[default]
        CancelMaker = 2,
        /// Cancel the resting order and the taker's remainder.
        CancelBoth = 3,
    }
}

/// Largest allowed speed bump: 100 ms in ns.
pub const MAX_SPEED_BUMP_NS: u64 = 100_000_000;

/// Hard upper bound on `Config::max_open_orders`.
pub const MAX_OPEN_ORDERS_LIMIT: u64 = 1 << 16;

/// Hard upper bound on `Config::max_pending_fills`.
pub const MAX_PENDING_FILLS_LIMIT: u64 = 1 << 16;

/// Hard upper bound on `Config::max_reverts`.
pub const MAX_REVERTS_LIMIT: u64 = 255;

/// A fill still pending this long after it matched is reverted: 5 min in ns.
pub const STALE_FILL_NS: u64 = 300_000_000_000;

/// Hard upper bound on the number of registered accounts.
pub const MAX_ACCOUNTS_LIMIT: u64 = 1 << 16;

/// Hard upper bound on the seen-set's entries, over every account and signer.
pub const MAX_SEEN_LIMIT: u64 = 1 << 20;

/// Market configuration, written in the input log header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Highest valid order price, in ticks. At least 1.
    pub max_price: Price,
    /// Largest valid order quantity, in lots. At least 1.
    pub max_qty: Qty,
    /// Speed bump in ns, `0..=MAX_SPEED_BUMP_NS`. 0 disables it.
    pub speed_bump_ns: u64,
    /// Self-trade prevention policy.
    pub self_trade: SelfTradePolicy,
    /// Most orders that may be resting or waiting at once, from 1 to
    /// `MAX_OPEN_ORDERS_LIMIT`.
    pub max_open_orders: u64,
    /// Most fills pending (neither finalized nor rolled back) at once, from
    /// 1 to `MAX_PENDING_FILLS_LIMIT`.
    pub max_pending_fills: u64,
    /// Reverts in a row, maker at fault, after which a taker is cancelled;
    /// from 1 to `MAX_REVERTS_LIMIT`.
    pub max_reverts: u64,

    /// Most resting or waiting orders per account, not counting reduce-only
    /// orders and IOCs; it also caps the account's waiting IOCs separately.
    pub max_open_orders_per_account: u64,
    /// Counted entries allowed per seen-set stream in any 5-minute window.
    /// Quota × 3 × accounts must not exceed `MAX_SEEN_LIMIT`.
    pub max_recent_orders_per_key: u64,
}

/// Why a configuration was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `max_price` is 0.
    ZeroMaxPrice,
    /// `max_qty` is 0.
    ZeroMaxQty,
    /// `speed_bump_ns` is above `MAX_SPEED_BUMP_NS`.
    SpeedBumpTooLarge,
    /// `max_open_orders` is 0 or above `MAX_OPEN_ORDERS_LIMIT`.
    BadMaxOpenOrders,
    /// `max_pending_fills` is 0 or above `MAX_PENDING_FILLS_LIMIT`.
    BadMaxPendingFills,
    /// `max_reverts` is 0 or above `MAX_REVERTS_LIMIT`.
    BadMaxReverts,

    /// `max_open_orders_per_account` is 0 or above `max_open_orders`.
    BadMaxOpenOrdersPerAccount,
    /// `max_recent_orders_per_key` is 0 or above `MAX_SEEN_LIMIT`.
    BadMaxRecentOrdersPerKey,
}

impl Config {
    /// Checks the configuration's bounds, returning the first violated.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_price.0 == 0 {
            return Err(ConfigError::ZeroMaxPrice);
        }
        if self.max_qty.0 == 0 {
            return Err(ConfigError::ZeroMaxQty);
        }
        if self.speed_bump_ns > MAX_SPEED_BUMP_NS {
            return Err(ConfigError::SpeedBumpTooLarge);
        }
        if !(1..=MAX_OPEN_ORDERS_LIMIT).contains(&self.max_open_orders) {
            return Err(ConfigError::BadMaxOpenOrders);
        }
        if !(1..=MAX_PENDING_FILLS_LIMIT).contains(&self.max_pending_fills) {
            return Err(ConfigError::BadMaxPendingFills);
        }
        if !(1..=MAX_REVERTS_LIMIT).contains(&self.max_reverts) {
            return Err(ConfigError::BadMaxReverts);
        }

        if !(1..=self.max_open_orders).contains(&self.max_open_orders_per_account) {
            return Err(ConfigError::BadMaxOpenOrdersPerAccount);
        }
        if !(1..=MAX_SEEN_LIMIT).contains(&self.max_recent_orders_per_key) {
            return Err(ConfigError::BadMaxRecentOrdersPerKey);
        }
        Ok(())
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::ZeroMaxPrice => f.write_str("max_price must be at least 1"),
            ConfigError::ZeroMaxQty => f.write_str("max_qty must be at least 1"),
            ConfigError::SpeedBumpTooLarge => {
                write!(f, "speed_bump_ns must be at most {MAX_SPEED_BUMP_NS}")
            }
            ConfigError::BadMaxOpenOrders => {
                write!(f, "max_open_orders must be 1..={MAX_OPEN_ORDERS_LIMIT}")
            }
            ConfigError::BadMaxPendingFills => {
                write!(f, "max_pending_fills must be 1..={MAX_PENDING_FILLS_LIMIT}")
            }
            ConfigError::BadMaxReverts => {
                write!(f, "max_reverts must be 1..={MAX_REVERTS_LIMIT}")
            }
            ConfigError::BadMaxOpenOrdersPerAccount => {
                f.write_str("max_open_orders_per_account must be 1..=max_open_orders")
            }
            ConfigError::BadMaxRecentOrdersPerKey => {
                write!(f, "max_recent_orders_per_key must be 1..={MAX_SEEN_LIMIT}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}
