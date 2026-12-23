//! Input and output events. The output log is a pure function of the input log.

use crate::types::{
    code_enum, AccountId, Fault, FillId, OrderId, OrderKind, Price, Qty, Side, Signer, Ts,
};

/// A request to place an order. The signature covers every field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NewOrder {
    /// Owner: the account whose position the order changes.
    pub account: AccountId,
    /// The account's own key, or the liquidator key (reduce-only only).
    pub signer: Signer,
    /// Buy or sell.
    pub side: Side,
    /// Limit, IOC, reduce-only IOC or post-only.
    pub kind: OrderKind,
    /// Limit price in ticks.
    pub price: Price,
    /// Quantity in lots.
    pub qty: Qty,
    /// When the client signed it, in ns; must be within the replay window.
    pub creation_ts: Ts,
    /// Chosen by the client; unique per (account, signer) within the window
    /// and among the account's live orders.
    pub client_order_id: u64,
    /// The order is void from this time on: after `creation_ts`, at most
    /// 30 days after it.
    pub expiry_ts: Ts,
}

/// A request to cancel an order, signed by the account's own key. The target
/// is named by the client order id the account signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CancelOrder {
    /// The account whose order is cancelled.
    pub account: AccountId,
    /// The `client_order_id` of the account's live (resting or waiting)
    /// order to cancel.
    pub target_client_order_id: u64,
    /// When the client signed it; same window as for orders.
    pub creation_ts: Ts,
    /// This cancel's own id, in the account's cancel stream of the seen-set.
    pub client_order_id: u64,
}

/// An Ed25519 signature, 64 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sig(pub [u8; 64]);

/// What an input event asks the engine to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputBody {
    /// Place a signed order.
    NewOrder(NewOrder, Sig),
    /// Cancel a resting or delayed order, signed by its owner.
    Cancel(CancelOrder, Sig),
    /// Advance time only, releasing delayed orders that are due.
    Tick,
    /// Number a checkpoint; replay commits to the state after it.
    Checkpoint,
    /// Mark a pending fill Finalized.
    Finalize {
        /// Any pending fill.
        fill: FillId,
    },
    /// Roll back a pending fill: the party at fault failed to settle it.
    Rollback {
        /// Any pending fill.
        fill: FillId,
        /// Who failed.
        at_fault: Fault,
    },
}

/// One input event. `ts` must never decrease across the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputEvent {
    /// Operator-assigned time in ns.
    pub ts: Ts,
    /// What to do.
    pub body: InputBody,
}

code_enum! {
    /// Why an input event was refused. The event has no other effect.
    pub enum RejectReason {
        /// `ts` is earlier than the previous accepted event's.
        TimestampDecreased = 1,
        /// Price is 0 or above `max_price`.
        PriceOutOfRange = 2,
        /// Quantity is 0 or above `max_qty`.
        QtyOutOfRange = 3,
        /// `ts + speed_bump` does not fit in a u64.
        TimestampOverflow = 4,
        /// The account has no live order with the cancel's target client
        /// order id. Liquidator orders are never a target.
        UnknownOrder = 5,
        // Codes 6 (was `NotOwner`), 7, 8, 9 and 12 (batches) are retired.
        /// An engine counter is exhausted (after 2^64 events).
        CounterExhausted = 10,
        /// The order would wait out the speed bump, but `max_open_orders`
        /// are already resting or waiting.
        TooManyOpenOrders = 11,
        // Code 13 (was `TooManyAccounts`) is retired.
        /// The account is at `max_open_orders_per_account` (for an IOC: its waiting IOCs).
        TooManyAccountOrders = 14,
        /// A reduce-only order would wait out the speed bump, but its
        /// account already has one reduce-only order waiting from this signer.
        ReduceOnlyPending = 15,
        /// A post-only order would trade on arrival.
        PostOnlyWouldCross = 16,
        /// The account is not in the header's registry.
        UnknownAccount = 17,
        /// The liquidator key signed an order that is not reduce-only.
        LiquidatorNotReduceOnly = 18,
        /// `expiry_ts` is not after `creation_ts`, or more than 30 days
        /// after it.
        BadExpiry = 19,
        /// `expiry_ts` is not after the event's `ts`.
        Expired = 20,
        /// `creation_ts` is more than 5 minutes before or 5 seconds after
        /// the event's `ts`.
        OutsideWindow = 21,
        /// The signature does not verify against the signer's key.
        BadSignature = 22,
        /// This client order id is already in its seen-set stream.
        Replayed = 23,
        /// The stream's quota is full, or an earlier input of the stream
        /// created no earlier than this one was refused for quota.
        TooManyRecentOrders = 24,
        /// The account already has a live order with this client order id.
        DuplicateClientOrderId = 25,
        /// The fill is unknown, already finalized or already rolled back.
        FillNotPending = 26,
        /// Finalizing or rolling back the fill would take a balance out of
        /// its integer range.
        BalanceOverflow = 27,
    }
}

code_enum! {
    /// Why an accepted order's quantity was cancelled.
    pub enum CancelReason {
        /// The owner sent a `Cancel`.
        UserCancel = 1,
        /// IOC remainder after matching.
        IocRemainder = 2,
        /// Self-trade prevention cancelled the taker's remainder.
        SelfTradeTaker = 3,
        /// Self-trade prevention cancelled this resting order.
        SelfTradeMaker = 4,
        /// Reduce-only: no position left to reduce on this side.
        ReduceOnly = 5,
        /// A balance or position would overflow its integer type.
        Overflow = 6,
        /// An engine counter is exhausted.
        CounterExhausted = 7,
        /// A limit remainder could not rest: `max_open_orders` orders are
        /// already resting or waiting.
        BookFull = 8,
        /// A limit remainder could not rest: its account is at
        /// `max_open_orders_per_account`.
        AccountFull = 9,
        /// The order reached its `expiry_ts`, at release, when matching
        /// reached it as a maker, or when a revert gave lots back.
        Expired = 10,
        /// A fill was rolled back with this order's maker at fault.
        MakerAtFault = 11,
        /// The taker's fills were reverted `max_reverts` times in a row.
        TooManyReverts = 12,
        /// `max_pending_fills` fills are already pending.
        PendingFillsFull = 13,
        /// Lots given back by a revert could not rest: the account has
        /// given the client order id to another live order.
        ClientOrderIdTaken = 14,
        /// Lots given back by a revert to an order already cancelled.
        TakerEnded = 15,
    }
}

code_enum! {
    /// Why a pending fill was rolled back.
    pub enum RevertReason {
        /// A `Rollback` with the maker at fault.
        MakerAtFault = 1,
        /// A `Rollback` with the taker at fault.
        TakerAtFault = 2,
        /// Still pending `STALE_FILL_NS` after it matched; the taker is
        /// held at fault.
        Stale = 3,
    }
}

code_enum! {
    /// What is wrong with an encoded file.
    pub enum DecodeErrorKind {
        /// The input ended in the middle of a header or record.
        Truncated = 1,
        /// The file does not start with the expected magic bytes.
        BadMagic = 2,
        /// The format version is not `codec::FORMAT_VERSION`.
        UnsupportedVersion = 3,
        /// The record tag is unknown.
        UnknownTag = 4,
        /// An enum field holds an unknown code.
        BadEnumValue = 5,
        /// The header's configuration fails `Config::validate`.
        BadConfig = 6,
        /// The header's account registry is empty, too large, out of order,
        /// or too large for the seen-set limit.
        BadRegistry = 7,
        /// A header key is not a canonical, non-weak Ed25519 public key, or
        /// two header keys are equal.
        BadKey = 8,
        /// A commit log's input sequence numbers are not strictly increasing.
        BadCommitOrder = 9,
        /// A proof's path is longer than `merkle::MAX_PATH_LEN`, or bytes
        /// follow it.
        BadProof = 10,
        /// A simulated quote file holds more than three quotes, signer keys
        /// not strictly increasing, or trailing bytes.
        BadQuotes = 11,
    }
}

/// A decoding failure and the byte offset of the header or record where it
/// was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError {
    /// Byte offset of the start of the bad record, or of the bad field
    /// of the header.
    pub offset: u64,
    /// What is wrong.
    pub kind: DecodeErrorKind,
}

/// A fill. Emitting it makes the fill Confirmed and pending, until it is
/// finalized or rolled back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trade {
    /// Engine-assigned, never reused.
    pub fill: FillId,
    /// The incoming order.
    pub taker_order: OrderId,
    /// The resting order.
    pub maker_order: OrderId,
    /// Taker's account.
    pub taker_account: AccountId,
    /// Maker's account.
    pub maker_account: AccountId,
    /// Taker's side. The maker is on the other side.
    pub taker_side: Side,
    /// Always the maker's price.
    pub price: Price,
    /// Lots traded, at least 1.
    pub qty: Qty,
}

/// Something the engine did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputEvent {
    /// A `NewOrder` passed validation and got this id.
    Accepted {
        /// The new order's id.
        order: OrderId,
    },
    /// The input event was refused and changed nothing.
    Rejected {
        /// Why.
        reason: RejectReason,
    },
    /// The order waits out the speed bump until `release_ts`.
    Delayed {
        /// The held order.
        order: OrderId,
        /// When it becomes eligible to match.
        release_ts: Ts,
    },
    /// A held order is now matched against the current book.
    Released {
        /// The released order.
        order: OrderId,
    },
    /// A revert gave the order lots back; they are matched again now,
    /// together with its resting remainder, which leaves the book.
    Rematched {
        /// The taker order.
        order: OrderId,
        /// Lots matched again: the restored lots plus the remainder.
        qty: Qty,
    },
    /// A fill.
    Trade(Trade),
    /// A limit order's remainder now rests on the book.
    Rested {
        /// The order.
        order: OrderId,
        /// Its side.
        side: Side,
        /// Its price.
        price: Price,
        /// Lots resting.
        remaining: Qty,
        /// Time-priority key; lower trades first at the same price.
        priority: u64,
    },
    /// Lots of an accepted order that will never trade.
    Cancelled {
        /// The order.
        order: OrderId,
        /// Lots cancelled.
        remaining: Qty,
        /// Why.
        reason: CancelReason,
    },
    /// A checkpoint; numbered from 0.
    Checkpointed {
        /// Its number.
        checkpoint: u64,
    },
    /// The fill is Finalized.
    FillFinalized {
        /// The fill.
        fill: FillId,
    },
    /// The fill is rolled back: its balances are reversed.
    FillRolledBack {
        /// The fill.
        fill: FillId,
        /// Why.
        reason: RevertReason,
    },
    /// The input log is malformed from `offset` on. Replay stops here.
    InputMalformed {
        /// What is wrong, and where.
        error: DecodeError,
    },
}

/// One output event, tagged with the input event that caused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputRecord {
    /// Sequence number of the input event being processed.
    pub input_seq: u64,
    /// Time of the action: the input's `ts`, or a delayed order's release time.
    pub ts: Ts,
    /// What happened.
    pub event: OutputEvent,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} at byte {}", self.kind, self.offset)
    }
}

impl std::error::Error for DecodeError {}
