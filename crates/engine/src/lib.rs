//! Deterministic single-market limit-order-book matching engine.
//! Learning project: not production software, not affiliated with any exchange.

pub mod auth;
pub mod book;
pub mod codec;
pub mod commit;
pub mod engine;
pub mod event;
pub mod leaf;
pub mod merkle;
pub mod par;
pub mod replay;
pub mod seen;
pub mod sim;
pub mod state;
#[cfg(any(test, feature = "test-keys"))]
pub mod test_keys;
pub mod types;

#[cfg(test)]
mod test_util;

pub use auth::{Domain, Header, HeaderError, ValidHeader, ROOT_SIGNERS, ROOT_THRESHOLD};
pub use book::{Book, RestingOrder};
pub use commit::{Commit, InclusionProof, SignedCommit, Standing};
pub use engine::{Checked, Engine};
pub use event::{
    CancelOrder, CancelReason, DecodeError, DecodeErrorKind, InputBody, InputEvent, NewOrder,
    OutputEvent, OutputRecord, RejectReason, RevertReason, Sig, Trade,
};
pub use leaf::{Answer, EngineLeaf, Leaf, LeafKey, Proof};
pub use replay::{replay, replay_with, Replay, Step};
pub use seen::{Seen, SeenKey, SeenTimes, Stream};
pub use state::{Account, DelayedOrder, PendingFill, State};
pub use types::{
    AccountId, Config, ConfigError, Fault, FillId, OrderId, OrderKind, Price, Qty, SelfTradePolicy,
    Side, Signer, Ts, MAX_ACCOUNTS_LIMIT, MAX_OPEN_ORDERS_LIMIT, MAX_PENDING_FILLS_LIMIT,
    MAX_REVERTS_LIMIT, MAX_SEEN_LIMIT, MAX_SPEED_BUMP_NS, STALE_FILL_NS,
};
