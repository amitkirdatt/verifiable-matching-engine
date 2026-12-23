//! Signed orders: the header's key registry, the bytes each signature
//! covers, and the checks on every signed input. Ed25519 via `verify_strict`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};

use crate::event::{CancelOrder, NewOrder, RejectReason, Sig};
use crate::types::{
    AccountId, Config, ConfigError, OrderKind, Signer, Ts, MAX_ACCOUNTS_LIMIT, MAX_SEEN_LIMIT,
};

/// Domain tag for a signed order. Tags end in a zero byte, so no tag is a
/// prefix of another.
pub const ORDER_TAG: &[u8] = b"VME/v1/order\0";
/// Domain tag for a signed cancel.
pub const CANCEL_TAG: &[u8] = b"VME/v1/cancel\0";

/// Length of a signed order message: tag, domain, account, signer, side,
/// kind, price, qty, creation, client order id and expiry.
pub const ORDER_MESSAGE_LEN: usize = 80;
/// Length of a signed cancel message: tag, domain (2 × u64), account,
/// target client order id, creation and client order id (4 × u64).
pub const CANCEL_MESSAGE_LEN: usize = 62;
const _: () = assert!(ORDER_MESSAGE_LEN == ORDER_TAG.len() + 8 * 2 + 8 + 3 + 8 * 5);
const _: () = assert!(CANCEL_MESSAGE_LEN == CANCEL_TAG.len() + 8 * 2 + 8 * 4);

/// An order's `creation_ts` may be at most this long before the event's
/// `ts`: 5 minutes.
pub const WINDOW_PAST_NS: u64 = 300_000_000_000;
/// ... and at most this long after it: 5 seconds.
pub const WINDOW_FUTURE_NS: u64 = 5_000_000_000;
/// Longest allowed lifetime, `expiry_ts - creation_ts`: 30 days.
pub const MAX_EXPIRY_NS: u64 = 30 * 24 * 3_600 * 1_000_000_000;

/// Seen-set streams per account: its own orders, the liquidator's orders
/// for it, and its cancels.
pub const STREAMS_PER_ACCOUNT: u64 = 3;

/// How many keys sign commit roots.
pub const ROOT_SIGNERS: usize = 3;
/// How many distinct signers must sign a commit for it to be certified.
pub const ROOT_THRESHOLD: usize = 2;
const _: () = assert!(ROOT_THRESHOLD <= ROOT_SIGNERS && ROOT_THRESHOLD * 2 > ROOT_SIGNERS);

/// Which deployment and market a signature is for; part of every signed
/// message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domain {
    /// Chosen by the operator for this deployment.
    pub deployment_id: u64,
    /// The single market this log is for.
    pub market_id: u64,
}

/// Everything in the input log header. [`Header::validate`] turns it into
/// the [`ValidHeader`] the engine and encoder take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Matching rules and caps.
    pub config: Config,
    /// Deployment and market ids.
    pub domain: Domain,
    /// The key that may sign reduce-only orders for any account.
    pub liquidator: [u8; 32],
    /// The three root signers' keys.
    pub signers: [[u8; 32]; ROOT_SIGNERS],
    /// Every account that may trade, with its public key: at least one, at
    /// most `MAX_ACCOUNTS_LIMIT`.
    pub accounts: BTreeMap<AccountId, [u8; 32]>,
}

/// Why a header was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// The configuration is out of bounds.
    Config(ConfigError),
    /// The registry is empty or holds more than `MAX_ACCOUNTS_LIMIT`
    /// accounts.
    BadAccountCount,
    /// `max_recent_orders_per_key` × `STREAMS_PER_ACCOUNT` × accounts is
    /// above `MAX_SEEN_LIMIT`.
    SeenSetTooLarge,
    /// This account's key is not a canonical, non-weak Ed25519 public key.
    BadAccountKey(AccountId),
    /// The liquidator key is not a canonical, non-weak Ed25519 public key.
    BadLiquidatorKey,
    /// This root signer's key (by index) is not a canonical, non-weak
    /// Ed25519 key, or equals the liquidator's or an earlier signer's key.
    BadSignerKey(u8),
    /// This account's key equals the liquidator key, a signer key or an
    /// earlier account's key.
    DuplicateKey(AccountId),
}

impl std::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeaderError::Config(e) => write!(f, "{e}"),
            HeaderError::BadAccountCount => {
                write!(f, "need 1..={MAX_ACCOUNTS_LIMIT} accounts")
            }
            HeaderError::SeenSetTooLarge => write!(
                f,
                "max_recent_orders_per_key * {STREAMS_PER_ACCOUNT} * accounts must be at most \
                 {MAX_SEEN_LIMIT}"
            ),
            HeaderError::BadAccountKey(a) => write!(f, "bad public key for account {}", a.0),
            HeaderError::BadLiquidatorKey => f.write_str("bad liquidator public key"),
            HeaderError::BadSignerKey(i) => write!(
                f,
                "bad root signer key {i}, or equal to the liquidator key or another signer key"
            ),
            HeaderError::DuplicateKey(a) => {
                write!(f, "account {} reuses another header key", a.0)
            }
        }
    }
}

impl std::error::Error for HeaderError {}

/// Parses a public key that `verify_strict` accepts, refusing small-order
/// points and non-canonical encodings.
#[must_use]
pub fn parse_key(bytes: &[u8; 32]) -> Option<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes).ok()?;
    let canonical = key.to_edwards().compress().to_bytes() == *bytes;
    (canonical && !key.is_weak()).then_some(key)
}

/// The header's keys, parsed once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Keys {
    domain: Domain,
    liquidator: VerifyingKey,
    signers: [VerifyingKey; ROOT_SIGNERS],
    accounts: BTreeMap<AccountId, VerifyingKey>,
}

impl Keys {
    /// The keys that sign commit roots, in header order.
    pub(crate) fn signers(&self) -> &[VerifyingKey; ROOT_SIGNERS] {
        &self.signers
    }

    /// The signing domain.
    pub(crate) fn domain(&self) -> Domain {
        self.domain
    }
}

/// A header that passed [`Header::validate`], with its keys parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidHeader {
    header: Header,
    keys: Keys,
}

impl ValidHeader {
    /// The header itself.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    pub(crate) fn keys(&self) -> &Keys {
        &self.keys
    }
}

impl Header {
    /// Checks the configuration, the registry's size and every key, and
    /// parses the keys. Returns the first problem found.
    pub fn validate(&self) -> Result<ValidHeader, HeaderError> {
        self.config.validate().map_err(HeaderError::Config)?;
        let n = u64::try_from(self.accounts.len()).unwrap_or(u64::MAX);
        if !(1..=MAX_ACCOUNTS_LIMIT).contains(&n) {
            return Err(HeaderError::BadAccountCount);
        }
        let total = self
            .config
            .max_recent_orders_per_key
            .checked_mul(n)
            .and_then(|x| x.checked_mul(STREAMS_PER_ACCOUNT));
        if total.is_none_or(|t| t > MAX_SEEN_LIMIT) {
            return Err(HeaderError::SeenSetTooLarge);
        }
        let liquidator = parse_key(&self.liquidator).ok_or(HeaderError::BadLiquidatorKey)?;
        // Keys are canonical, so equal points have equal bytes.
        let mut used = BTreeSet::from([self.liquidator]);
        let mut signer = |i: u8, bytes: &[u8; 32]| {
            let key = parse_key(bytes).ok_or(HeaderError::BadSignerKey(i))?;
            if !used.insert(*bytes) {
                return Err(HeaderError::BadSignerKey(i));
            }
            Ok(key)
        };
        let [s0, s1, s2] = &self.signers;
        let signers = [signer(0, s0)?, signer(1, s1)?, signer(2, s2)?];
        let mut accounts = BTreeMap::new();
        for (a, bytes) in &self.accounts {
            let key = parse_key(bytes).ok_or(HeaderError::BadAccountKey(*a))?;
            if !used.insert(*bytes) {
                return Err(HeaderError::DuplicateKey(*a));
            }
            accounts.insert(*a, key);
        }
        Ok(ValidHeader {
            header: self.clone(),
            keys: Keys {
                domain: self.domain,
                liquidator,
                signers,
                accounts,
            },
        })
    }
}

// ------------------------------------------------------- signed messages

/// Writes `parts` into a fixed-size message; the const asserts above make
/// every write fit exactly.
pub(crate) fn message<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut m = [0u8; N];
    let mut rest: &mut [u8] = &mut m;
    let fits = parts.iter().all(|p| rest.write_all(p).is_ok());
    debug_assert!(fits && rest.is_empty(), "message length mismatch");
    m
}

/// The exact bytes an order's signature covers: the tag, the domain, then
/// every field at a fixed width.
#[must_use]
pub fn order_message(domain: Domain, o: &NewOrder) -> [u8; ORDER_MESSAGE_LEN] {
    message(&[
        ORDER_TAG,
        &domain.deployment_id.to_le_bytes(),
        &domain.market_id.to_le_bytes(),
        &o.account.0.to_le_bytes(),
        &[o.signer.code(), o.side.code(), o.kind.code()],
        &o.price.0.to_le_bytes(),
        &o.qty.0.to_le_bytes(),
        &o.creation_ts.0.to_le_bytes(),
        &o.client_order_id.to_le_bytes(),
        &o.expiry_ts.0.to_le_bytes(),
    ])
}

/// The exact bytes a cancel's signature covers.
#[must_use]
pub fn cancel_message(domain: Domain, c: &CancelOrder) -> [u8; CANCEL_MESSAGE_LEN] {
    message(&[
        CANCEL_TAG,
        &domain.deployment_id.to_le_bytes(),
        &domain.market_id.to_le_bytes(),
        &c.account.0.to_le_bytes(),
        &c.target_client_order_id.to_le_bytes(),
        &c.creation_ts.0.to_le_bytes(),
        &c.client_order_id.to_le_bytes(),
    ])
}

/// Signs an order, as a client would.
#[must_use]
pub fn sign_order(key: &SigningKey, domain: Domain, o: &NewOrder) -> Sig {
    Sig(key.sign(&order_message(domain, o)).to_bytes())
}

/// Signs a cancel, as a client would.
#[must_use]
pub fn sign_cancel(key: &SigningKey, domain: Domain, c: &CancelOrder) -> Sig {
    Sig(key.sign(&cancel_message(domain, c)).to_bytes())
}

// ---------------------------------------------------------------- checks

/// Is `creation` within the replay window around `now`? Saturates at 0 and
/// `u64::MAX`.
pub(crate) fn in_window(creation: Ts, now: Ts) -> bool {
    creation.0 >= now.0.saturating_sub(WINDOW_PAST_NS)
        && creation.0 <= now.0.saturating_add(WINDOW_FUTURE_NS)
}

/// Strict Ed25519 verification.
pub(crate) fn verify(key: &VerifyingKey, msg: &[u8], sig: &Sig) -> bool {
    key.verify_strict(msg, &Signature::from_bytes(&sig.0))
        .is_ok()
}

impl Keys {
    /// The stateless checks on a signed order: registry, signer, expiry,
    /// window, then the signature.
    pub(crate) fn check_order(&self, now: Ts, o: &NewOrder, sig: &Sig) -> Option<RejectReason> {
        let Some(account_key) = self.accounts.get(&o.account) else {
            return Some(RejectReason::UnknownAccount);
        };
        let key = match o.signer {
            Signer::Account => account_key,
            Signer::Liquidator if o.kind == OrderKind::ReduceOnlyIoc => &self.liquidator,
            Signer::Liquidator => return Some(RejectReason::LiquidatorNotReduceOnly),
        };
        let latest = o.creation_ts.0.saturating_add(MAX_EXPIRY_NS);
        if o.expiry_ts <= o.creation_ts || o.expiry_ts.0 > latest {
            return Some(RejectReason::BadExpiry);
        }
        if o.expiry_ts <= now {
            return Some(RejectReason::Expired);
        }
        if !in_window(o.creation_ts, now) {
            return Some(RejectReason::OutsideWindow);
        }
        if !verify(key, &order_message(self.domain, o), sig) {
            return Some(RejectReason::BadSignature);
        }
        None
    }

    /// The same for a cancel: registry, window, signature.
    pub(crate) fn check_cancel(&self, now: Ts, c: &CancelOrder, sig: &Sig) -> Option<RejectReason> {
        let Some(key) = self.accounts.get(&c.account) else {
            return Some(RejectReason::UnknownAccount);
        };
        if !in_window(c.creation_ts, now) {
            return Some(RejectReason::OutsideWindow);
        }
        if !verify(key, &cancel_message(self.domain, c), sig) {
            return Some(RejectReason::BadSignature);
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::test_keys;
    use crate::types::{Price, Qty, Side};

    const D: Domain = Domain {
        deployment_id: 7,
        market_id: 9,
    };

    fn order() -> NewOrder {
        NewOrder {
            account: AccountId(1),
            signer: Signer::Account,
            side: Side::Buy,
            kind: OrderKind::Limit,
            price: Price(100),
            qty: Qty(5),
            creation_ts: Ts(1_000),
            client_order_id: 42,
            expiry_ts: Ts(1_000 + MAX_EXPIRY_NS),
        }
    }

    fn keys() -> Keys {
        let h = test_keys::header(crate::test_util::config(0, Default::default()), D, &[1, 2]);
        h.validate().unwrap().keys().clone()
    }

    fn err(h: &Header) -> Option<HeaderError> {
        h.validate().err()
    }

    #[test]
    fn tags_are_distinct_and_prefix_free() {
        assert!(!ORDER_TAG.starts_with(CANCEL_TAG) && !CANCEL_TAG.starts_with(ORDER_TAG));
        assert_eq!(ORDER_TAG.last(), Some(&0));
        assert_eq!(CANCEL_TAG.last(), Some(&0));
    }

    #[test]
    fn every_signed_field_changes_the_message() {
        let base = order_message(D, &order());
        let o = order();
        let variants = [
            NewOrder {
                account: AccountId(2),
                ..o
            },
            NewOrder {
                signer: Signer::Liquidator,
                ..o
            },
            NewOrder {
                side: Side::Sell,
                ..o
            },
            NewOrder {
                kind: OrderKind::Ioc,
                ..o
            },
            NewOrder {
                price: Price(101),
                ..o
            },
            NewOrder { qty: Qty(6), ..o },
            NewOrder {
                creation_ts: Ts(1_001),
                ..o
            },
            NewOrder {
                client_order_id: 43,
                ..o
            },
            NewOrder {
                expiry_ts: Ts(1_001),
                ..o
            },
        ];
        for v in variants {
            assert_ne!(order_message(D, &v), base, "{v:?}");
        }
        for d in [
            Domain {
                deployment_id: 8,
                ..D
            },
            Domain { market_id: 10, ..D },
        ] {
            assert_ne!(order_message(d, &o), base);
        }
        let c = CancelOrder {
            account: AccountId(1),
            target_client_order_id: 42,
            creation_ts: Ts(1_000),
            client_order_id: 43,
        };
        let cbase = cancel_message(D, &c);
        let cvariants = [
            CancelOrder {
                account: AccountId(2),
                ..c
            },
            CancelOrder {
                target_client_order_id: 41,
                ..c
            },
            CancelOrder {
                creation_ts: Ts(1_001),
                ..c
            },
            CancelOrder {
                client_order_id: 44,
                ..c
            },
        ];
        for v in cvariants {
            assert_ne!(cancel_message(D, &v), cbase, "{v:?}");
        }
        assert_ne!(cancel_message(Domain { market_id: 10, ..D }, &c), cbase);
        // The tag is the message's prefix, and the field values sit at
        // fixed offsets: the client order id ends 8 bytes before expiry.
        assert!(base.starts_with(ORDER_TAG) && cbase.starts_with(CANCEL_TAG));
        assert_eq!(
            base[ORDER_MESSAGE_LEN - 16..ORDER_MESSAGE_LEN - 8],
            42u64.to_le_bytes()
        );
        assert_eq!(cbase[CANCEL_MESSAGE_LEN - 8..], 43u64.to_le_bytes());
    }

    /// `s + L`: the same scalar, not reduced (little-endian add of the group
    /// order L to the signature's second half).
    fn add_group_order(sig: Sig) -> Sig {
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut out = sig;
        let mut carry = 0u16;
        for (i, l) in L.iter().enumerate() {
            let v = u16::from(sig.0[32 + i]) + u16::from(*l) + carry;
            out.0[32 + i] = (v & 0xff) as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        out
    }

    #[test]
    fn signature_checks() {
        let k = keys();
        let o = order();
        let now = Ts(1_000);
        let sig = sign_order(&test_keys::account(1), D, &o);
        assert_eq!(k.check_order(now, &o, &sig), None);
        // Signed by another account's key, or for another domain.
        let other = sign_order(&test_keys::account(2), D, &o);
        assert_eq!(
            k.check_order(now, &o, &other),
            Some(RejectReason::BadSignature)
        );
        let wrong_domain = sign_order(&test_keys::account(1), Domain { market_id: 1, ..D }, &o);
        assert_eq!(
            k.check_order(now, &o, &wrong_domain),
            Some(RejectReason::BadSignature)
        );
        // A field changed after signing.
        let moved = NewOrder {
            price: Price(99),
            ..o
        };
        assert_eq!(
            k.check_order(now, &moved, &sig),
            Some(RejectReason::BadSignature)
        );
        // One flipped bit anywhere in the signature.
        for i in 0..64 {
            let mut bad = sig;
            bad.0[i] ^= 1;
            assert_eq!(
                k.check_order(now, &o, &bad),
                Some(RejectReason::BadSignature),
                "byte {i}"
            );
        }
        // Malleability: `verify_strict` refuses s + L and a small-order R
        // (the identity, y = 1).
        assert_eq!(
            k.check_order(now, &o, &add_group_order(sig)),
            Some(RejectReason::BadSignature)
        );
        let mut small_r = sig;
        small_r.0[..32].copy_from_slice(&identity());
        assert_eq!(
            k.check_order(now, &o, &small_r),
            Some(RejectReason::BadSignature)
        );
        // Unknown account.
        let stranger = NewOrder {
            account: AccountId(3),
            ..o
        };
        let s = sign_order(&test_keys::account(3), D, &stranger);
        assert_eq!(
            k.check_order(now, &stranger, &s),
            Some(RejectReason::UnknownAccount)
        );
    }

    #[test]
    fn liquidator_signs_only_reduce_only() {
        let k = keys();
        let now = Ts(1_000);
        let lim = NewOrder {
            signer: Signer::Liquidator,
            ..order()
        };
        let s = sign_order(&test_keys::liquidator(), D, &lim);
        assert_eq!(
            k.check_order(now, &lim, &s),
            Some(RejectReason::LiquidatorNotReduceOnly)
        );
        let ro = NewOrder {
            kind: OrderKind::ReduceOnlyIoc,
            ..lim
        };
        let s = sign_order(&test_keys::liquidator(), D, &ro);
        assert_eq!(k.check_order(now, &ro, &s), None);
        // The account's own key cannot sign as the liquidator.
        let s = sign_order(&test_keys::account(1), D, &ro);
        assert_eq!(
            k.check_order(now, &ro, &s),
            Some(RejectReason::BadSignature)
        );
    }

    #[test]
    fn expiry_and_window_bounds() {
        let k = keys();
        let check = |now: u64, o: NewOrder| {
            let s = sign_order(&test_keys::account(1), D, &o);
            k.check_order(Ts(now), &o, &s)
        };
        // Created at 1_000. Expiry must be after creation and at most 30
        // days after it.
        let o = order();
        assert_eq!(
            check(
                1_000,
                NewOrder {
                    expiry_ts: Ts(1_000),
                    ..o
                }
            ),
            Some(RejectReason::BadExpiry)
        );
        let last = Ts(1_000 + MAX_EXPIRY_NS);
        assert_eq!(
            check(
                1_000,
                NewOrder {
                    expiry_ts: last,
                    ..o
                }
            ),
            None
        );
        let over = Ts(last.0 + 1);
        assert_eq!(
            check(
                1_000,
                NewOrder {
                    expiry_ts: over,
                    ..o
                }
            ),
            Some(RejectReason::BadExpiry)
        );
        // Expiry must be after the event time.
        let short = NewOrder {
            expiry_ts: Ts(1_010),
            ..o
        };
        assert_eq!(check(1_009, short), None);
        assert_eq!(check(1_010, short), Some(RejectReason::Expired));
        // Window: creation at most 5 s after and 5 min before the event.
        let created = |c: u64| NewOrder {
            creation_ts: Ts(c),
            expiry_ts: Ts(c.saturating_add(MAX_EXPIRY_NS)),
            ..o
        };
        let now = 10 * WINDOW_PAST_NS;
        assert_eq!(check(now, created(now + WINDOW_FUTURE_NS)), None);
        assert_eq!(
            check(now, created(now + WINDOW_FUTURE_NS + 1)),
            Some(RejectReason::OutsideWindow)
        );
        assert_eq!(check(now, created(now - WINDOW_PAST_NS)), None);
        assert_eq!(
            check(now, created(now - WINDOW_PAST_NS - 1)),
            Some(RejectReason::OutsideWindow)
        );
        // Near u64::MAX the bounds saturate instead of overflowing.
        let end = created(u64::MAX - 1);
        let end = NewOrder {
            expiry_ts: Ts(u64::MAX),
            ..end
        };
        assert_eq!(check(u64::MAX - 2, end), None);
    }

    /// The identity point, y = 1: a small-order point.
    fn identity() -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    }

    #[test]
    fn header_bounds() {
        let cfg = crate::test_util::config(0, Default::default());
        let ok = test_keys::header(cfg, D, &[1, 2, 3]);
        assert_eq!(err(&ok), None);
        assert_eq!(ok.validate().unwrap().header(), &ok);
        let mut empty = ok.clone();
        empty.accounts.clear();
        assert_eq!(err(&empty), Some(HeaderError::BadAccountCount));
        // One account over the limit. The count is checked before any key.
        let limit = crate::Config {
            max_recent_orders_per_key: 1,
            ..cfg
        };
        let mut big = test_keys::header(limit, D, &[1]);
        big.accounts = (0..=MAX_ACCOUNTS_LIMIT)
            .map(|a| (AccountId(a), [0u8; 32]))
            .collect();
        assert_eq!(err(&big), Some(HeaderError::BadAccountCount));
        // 3 accounts × 3 streams × quota must fit in MAX_SEEN_LIMIT.
        let fits = crate::Config {
            max_recent_orders_per_key: MAX_SEEN_LIMIT / 9,
            ..cfg
        };
        assert_eq!(err(&test_keys::header(fits, D, &[1, 2, 3])), None);
        let over = crate::Config {
            max_recent_orders_per_key: MAX_SEEN_LIMIT / 9 + 1,
            ..cfg
        };
        assert_eq!(
            err(&test_keys::header(over, D, &[1, 2, 3])),
            Some(HeaderError::SeenSetTooLarge)
        );
        // A weak (small-order) key.
        let mut weak = ok.clone();
        weak.accounts.insert(AccountId(2), identity());
        assert_eq!(err(&weak), Some(HeaderError::BadAccountKey(AccountId(2))));
        let mut weak_liq = ok.clone();
        weak_liq.liquidator = identity();
        assert_eq!(err(&weak_liq), Some(HeaderError::BadLiquidatorKey));
        for i in 0..3u8 {
            let at = usize::from(i);
            let mut weak_signer = ok.clone();
            weak_signer.signers[at] = identity();
            assert_eq!(err(&weak_signer), Some(HeaderError::BadSignerKey(i)));
            let mut signer_is_liq = ok.clone();
            signer_is_liq.signers[at] = ok.liquidator;
            assert_eq!(err(&signer_is_liq), Some(HeaderError::BadSignerKey(i)));
            let mut signer_dup = ok.clone();
            signer_dup.accounts.insert(AccountId(2), ok.signers[at]);
            assert_eq!(
                err(&signer_dup),
                Some(HeaderError::DuplicateKey(AccountId(2)))
            );
        }
        // One key counted twice as a signer.
        let mut twice = ok.clone();
        twice.signers[2] = ok.signers[0];
        assert_eq!(err(&twice), Some(HeaderError::BadSignerKey(2)));
        // The same key twice: the liquidator's, or another account's.
        let mut liq_dup = ok.clone();
        liq_dup.accounts.insert(AccountId(2), ok.liquidator);
        assert_eq!(err(&liq_dup), Some(HeaderError::DuplicateKey(AccountId(2))));
        let mut acct_dup = ok.clone();
        acct_dup
            .accounts
            .insert(AccountId(3), ok.accounts[&AccountId(1)]);
        assert_eq!(
            err(&acct_dup),
            Some(HeaderError::DuplicateKey(AccountId(3)))
        );
    }

    /// A y coordinate of p + y (p = 2^255 - 19) is a second encoding of y's
    /// point; `parse_key` refuses it.
    #[test]
    fn non_canonical_key_encodings_are_refused() {
        let mut tried = 0;
        for y in 0u8..19 {
            let mut canonical = [0u8; 32];
            canonical[0] = y;
            let mut other = [0xffu8; 32];
            other[0] = 237 + y; // 2^255 - 19 + y, little-endian
            other[31] = 0x7f;
            let Ok(k) = VerifyingKey::from_bytes(&other) else {
                continue;
            };
            if k.is_weak() {
                continue;
            }
            tried += 1;
            assert!(parse_key(&other).is_none(), "y = {y}");
            assert!(parse_key(&canonical).is_some(), "y = {y}");
        }
        assert!(tried > 0);
    }
}
