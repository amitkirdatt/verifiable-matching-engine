//! The leaves of the engine's Merkle tree, and proofs that a key's leaf is
//! or is not in a tree.
//!
//! A leaf is a type byte and fixed-width fields (integers little-endian,
//! as in `codec.rs`); its key is the type byte and the fields named by
//! the leaf's id (none for the engine leaf). A leaf sits at path
//! SHA-256(`VME/v1/key\0` ‖ key) and hashes as SHA-256(`VME/v3/leaf\0` ‖
//! leaf). A resting order keeps only what matching still uses: the input
//! log has the rest.
//!
//! ```text
//! leaf = type:u8 fields
//!   1 Engine    next_input_seq next_priority next_fill next_checkpoint
//!               last_ts                                         (41 bytes)
//!   2 Account   account position:i128 quote:i128 settled_position:i128
//!               settled_quote:i128                              (73 bytes)
//!   3 Resting   order account client_order_id side:u8 price remaining
//!               priority expiry_ts                              (58 bytes)
//!   4 Waiting   order release_ts order_fields                   (68 bytes)
//!   5 Pending   fill first_fill matched_ts maker_order maker_account
//!               taker_order price qty order_fields             (116 bytes)
//!   6 Reverts   taker_order count                               (17 bytes)
//!   7 Ended     taker_order                                      (9 bytes)
//!   8 Seen      account stream:u8 client_order_id quota_from_ts
//!               kept_from_ts                                    (34 bytes)
//!   9 Watermark account stream:u8 ts                            (18 bytes)
//! order_fields = account signer:u8 side:u8 kind:u8 price qty creation_ts
//!                client_order_id expiry_ts      (the signed order, no sig)
//! ```
//!
//! Unmarked fields are `u64`. Keys sort by type, then id, which is the
//! leaves' order in the state.

use std::collections::BTreeSet;

use crate::book::RestingOrder;
use crate::codec::{put_u64, Reader, R};
use crate::event::{DecodeErrorKind, NewOrder};
use crate::merkle::{self, Hash, Path, Tree};
use crate::par;
use crate::seen::{Seen, SeenKey, SeenTimes, Stream};
use crate::state::{len_u64, Account, DelayedOrder, PendingFill, State};
use crate::types::{AccountId, FillId, OrderId, OrderKind, Price, Qty, Side, Signer, Ts};

/// The engine's counters and clock: the state outside the book, accounts,
/// fills and seen-set that replay needs to continue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineLeaf {
    /// Sequence number the next input will get.
    pub next_input_seq: u64,
    /// Priority the next order to rest will get.
    pub next_priority: u64,
    /// Id the next fill will get.
    pub next_fill: u64,
    /// Number the next checkpoint will get.
    pub next_checkpoint: u64,
    /// Time of the last accepted input.
    pub last_ts: Ts,
}

/// One leaf of the engine's Merkle tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Leaf {
    /// Counters and clock.
    Engine(EngineLeaf),
    /// One account's live and settled balances.
    Account(AccountId, Account),
    /// One resting order.
    Resting(OrderId, RestingOrder),
    /// One order waiting out the speed bump.
    Waiting(OrderId, DelayedOrder),
    /// One pending fill.
    Pending(FillId, PendingFill),
    /// One taker order's revert count.
    Reverts(OrderId, u64),
    /// One cancelled taker order that still has pending fills.
    Ended(OrderId),
    /// One seen-set entry and its two times.
    Seen(SeenKey, SeenTimes),
    /// One stream's quota watermark.
    Watermark(AccountId, Stream, Ts),
}

/// What a leaf is about. The variant order is the leaf type order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LeafKey {
    /// The one engine leaf.
    Engine,
    /// An account.
    Account(AccountId),
    /// A resting order.
    Resting(OrderId),
    /// A waiting order.
    Waiting(OrderId),
    /// A pending fill.
    Pending(FillId),
    /// A taker order's revert count.
    Reverts(OrderId),
    /// A cancelled taker order with pending fills.
    Ended(OrderId),
    /// A seen-set entry.
    Seen(SeenKey),
    /// A stream's watermark.
    Watermark(AccountId, Stream),
}

fn put_i128(buf: &mut Vec<u8>, v: i128) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn read_i128(r: &mut Reader<'_>) -> R<i128> {
    Ok(i128::from_le_bytes(r.bytes::<16>()?))
}

fn put_order(buf: &mut Vec<u8>, o: &NewOrder) {
    let NewOrder {
        account,
        signer,
        side,
        kind,
        price,
        qty,
        creation_ts,
        client_order_id,
        expiry_ts,
    } = o;
    put_u64(buf, account.0);
    buf.push(signer.code());
    buf.push(side.code());
    buf.push(kind.code());
    put_u64(buf, price.0);
    put_u64(buf, qty.0);
    put_u64(buf, creation_ts.0);
    put_u64(buf, *client_order_id);
    put_u64(buf, expiry_ts.0);
}

fn read_order(r: &mut Reader<'_>) -> R<NewOrder> {
    Ok(NewOrder {
        account: AccountId(r.u64()?),
        signer: r.code(Signer::from_code)?,
        side: r.code(Side::from_code)?,
        kind: r.code(OrderKind::from_code)?,
        price: Price(r.u64()?),
        qty: Qty(r.u64()?),
        creation_ts: Ts(r.u64()?),
        client_order_id: r.u64()?,
        expiry_ts: Ts(r.u64()?),
    })
}

impl LeafKey {
    /// Appends the key's canonical encoding: the leaf type, then the key
    /// fields. Every leaf's encoding starts with its key's.
    pub fn encode(&self, buf: &mut Vec<u8>) {
        match *self {
            LeafKey::Engine => buf.push(1),
            LeafKey::Account(id) => {
                buf.push(2);
                put_u64(buf, id.0);
            }
            LeafKey::Resting(id) => {
                buf.push(3);
                put_u64(buf, id.0);
            }
            LeafKey::Waiting(id) => {
                buf.push(4);
                put_u64(buf, id.0);
            }
            LeafKey::Pending(fill) => {
                buf.push(5);
                put_u64(buf, fill.0);
            }
            LeafKey::Reverts(id) => {
                buf.push(6);
                put_u64(buf, id.0);
            }
            LeafKey::Ended(id) => {
                buf.push(7);
                put_u64(buf, id.0);
            }
            LeafKey::Seen(SeenKey {
                account,
                stream,
                client_order_id,
            }) => {
                buf.push(8);
                put_u64(buf, account.0);
                buf.push(stream.code());
                put_u64(buf, client_order_id);
            }
            LeafKey::Watermark(account, stream) => {
                buf.push(9);
                put_u64(buf, account.0);
                buf.push(stream.code());
            }
        }
    }

    /// Reads one key.
    pub(crate) fn read(r: &mut Reader<'_>) -> R<LeafKey> {
        Ok(match r.u8()? {
            1 => LeafKey::Engine,
            2 => LeafKey::Account(AccountId(r.u64()?)),
            3 => LeafKey::Resting(OrderId(r.u64()?)),
            4 => LeafKey::Waiting(OrderId(r.u64()?)),
            5 => LeafKey::Pending(FillId(r.u64()?)),
            6 => LeafKey::Reverts(OrderId(r.u64()?)),
            7 => LeafKey::Ended(OrderId(r.u64()?)),
            8 => LeafKey::Seen(SeenKey {
                account: AccountId(r.u64()?),
                stream: r.code(Stream::from_code)?,
                client_order_id: r.u64()?,
            }),
            9 => LeafKey::Watermark(AccountId(r.u64()?), r.code(Stream::from_code)?),
            _ => return Err(DecodeErrorKind::UnknownTag),
        })
    }

    /// Where the key's leaf sits in the tree.
    #[must_use]
    pub fn path(&self) -> Path {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        merkle::key_path(&buf)
    }
}

impl Leaf {
    /// The leaf's key.
    #[must_use]
    pub fn key(&self) -> LeafKey {
        match self {
            Leaf::Engine(_) => LeafKey::Engine,
            Leaf::Account(a, _) => LeafKey::Account(*a),
            Leaf::Resting(id, _) => LeafKey::Resting(*id),
            Leaf::Waiting(id, _) => LeafKey::Waiting(*id),
            Leaf::Pending(f, _) => LeafKey::Pending(*f),
            Leaf::Reverts(id, _) => LeafKey::Reverts(*id),
            Leaf::Ended(id) => LeafKey::Ended(*id),
            Leaf::Seen(k, _) => LeafKey::Seen(*k),
            Leaf::Watermark(a, s, _) => LeafKey::Watermark(*a, *s),
        }
    }

    /// Appends the leaf's canonical encoding: its key, then its value.
    pub fn encode(&self, buf: &mut Vec<u8>) {
        self.key().encode(buf);
        match self {
            Leaf::Engine(e) => {
                let EngineLeaf {
                    next_input_seq,
                    next_priority,
                    next_fill,
                    next_checkpoint,
                    last_ts,
                } = e;
                put_u64(buf, *next_input_seq);
                put_u64(buf, *next_priority);
                put_u64(buf, *next_fill);
                put_u64(buf, *next_checkpoint);
                put_u64(buf, last_ts.0);
            }
            Leaf::Account(_, a) => {
                let Account {
                    position,
                    quote,
                    settled_position,
                    settled_quote,
                } = a;
                put_i128(buf, *position);
                put_i128(buf, *quote);
                put_i128(buf, *settled_position);
                put_i128(buf, *settled_quote);
            }
            Leaf::Resting(_, o) => {
                let RestingOrder {
                    account,
                    side,
                    price,
                    remaining,
                    priority,
                    expiry_ts,
                    client_order_id,
                } = o;
                put_u64(buf, account.0);
                put_u64(buf, *client_order_id);
                buf.push(side.code());
                put_u64(buf, price.0);
                put_u64(buf, remaining.0);
                put_u64(buf, *priority);
                put_u64(buf, expiry_ts.0);
            }
            Leaf::Waiting(_, d) => {
                let DelayedOrder { order, release_ts } = d;
                put_u64(buf, release_ts.0);
                put_order(buf, order);
            }
            Leaf::Pending(_, p) => {
                let PendingFill {
                    first_fill,
                    matched_ts,
                    maker_order,
                    maker_account,
                    taker_order,
                    taker,
                    price,
                    qty,
                } = p;
                put_u64(buf, first_fill.0);
                put_u64(buf, matched_ts.0);
                put_u64(buf, maker_order.0);
                put_u64(buf, maker_account.0);
                put_u64(buf, taker_order.0);
                put_u64(buf, price.0);
                put_u64(buf, qty.0);
                put_order(buf, taker);
            }
            Leaf::Reverts(_, n) => put_u64(buf, *n),
            Leaf::Ended(_) => {}
            Leaf::Seen(_, times) => {
                put_u64(buf, times.quota_from.0);
                put_u64(buf, times.kept_from.0);
            }
            Leaf::Watermark(_, _, ts) => put_u64(buf, ts.0),
        }
    }

    /// The leaf's canonical encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        buf
    }

    /// The leaf's hash in the tree.
    #[must_use]
    pub fn hash(&self) -> Hash {
        merkle::leaf_hash(&self.to_bytes())
    }

    /// The leaf's path and hash, as the tree holds them.
    #[must_use]
    pub(crate) fn entry(&self) -> (Path, Hash) {
        (self.key().path(), self.hash())
    }

    /// Reads one leaf.
    pub(crate) fn read(r: &mut Reader<'_>) -> R<Leaf> {
        let leaf = match LeafKey::read(r)? {
            LeafKey::Engine => Leaf::Engine(EngineLeaf {
                next_input_seq: r.u64()?,
                next_priority: r.u64()?,
                next_fill: r.u64()?,
                next_checkpoint: r.u64()?,
                last_ts: Ts(r.u64()?),
            }),
            LeafKey::Account(id) => Leaf::Account(
                id,
                Account {
                    position: read_i128(r)?,
                    quote: read_i128(r)?,
                    settled_position: read_i128(r)?,
                    settled_quote: read_i128(r)?,
                },
            ),
            LeafKey::Resting(id) => {
                let account = AccountId(r.u64()?);
                let client_order_id = r.u64()?;
                let order = RestingOrder {
                    account,
                    client_order_id,
                    side: r.code(Side::from_code)?,
                    price: Price(r.u64()?),
                    remaining: Qty(r.u64()?),
                    priority: r.u64()?,
                    expiry_ts: Ts(r.u64()?),
                };
                Leaf::Resting(id, order)
            }
            LeafKey::Waiting(id) => {
                let release_ts = Ts(r.u64()?);
                let order = read_order(r)?;
                Leaf::Waiting(id, DelayedOrder { order, release_ts })
            }
            LeafKey::Pending(fill) => Leaf::Pending(
                fill,
                PendingFill {
                    first_fill: FillId(r.u64()?),
                    matched_ts: Ts(r.u64()?),
                    maker_order: OrderId(r.u64()?),
                    maker_account: AccountId(r.u64()?),
                    taker_order: OrderId(r.u64()?),
                    price: Price(r.u64()?),
                    qty: Qty(r.u64()?),
                    taker: read_order(r)?,
                },
            ),
            LeafKey::Reverts(id) => Leaf::Reverts(id, r.u64()?),
            LeafKey::Ended(id) => Leaf::Ended(id),
            LeafKey::Seen(k) => Leaf::Seen(
                k,
                SeenTimes {
                    quota_from: Ts(r.u64()?),
                    kept_from: Ts(r.u64()?),
                },
            ),
            LeafKey::Watermark(account, stream) => Leaf::Watermark(account, stream, Ts(r.u64()?)),
        };
        Ok(leaf)
    }

    /// Decodes exactly one leaf, with nothing after it.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Leaf> {
        let mut r = Reader::new(bytes, 0);
        let leaf = Leaf::read(&mut r).ok()?;
        r.at_end().then_some(leaf)
    }
}

impl State {
    /// Calls `f` with each of the state's leaves (types 2 to 7), in key
    /// order. The derived indexes and counts are left out.
    pub fn for_each_leaf(&self, mut f: impl FnMut(Leaf)) {
        for (id, a) in self.accounts.iter() {
            f(Leaf::Account(*id, *a));
        }
        for (id, o) in self.book.orders() {
            f(Leaf::Resting(id, *o));
        }
        for (id, d) in self.delayed.iter() {
            f(Leaf::Waiting(*id, *d));
        }
        for (fill, p) in self.pending.iter() {
            f(Leaf::Pending(*fill, *p));
        }
        for (id, n) in self.reverts.iter() {
            f(Leaf::Reverts(*id, *n));
        }
        for id in self.ended.iter() {
            f(Leaf::Ended(*id));
        }
    }

    /// The state's leaf with this key, if there is one.
    #[must_use]
    pub(crate) fn leaf(&self, key: LeafKey) -> Option<Leaf> {
        match key {
            LeafKey::Account(id) => self.accounts.get(&id).map(|a| Leaf::Account(id, *a)),
            LeafKey::Resting(id) => self.book.order(id).map(|o| Leaf::Resting(id, *o)),
            LeafKey::Waiting(id) => self.delayed.get(&id).map(|d| Leaf::Waiting(id, *d)),
            LeafKey::Pending(f) => self.pending.get(&f).map(|p| Leaf::Pending(f, *p)),
            LeafKey::Reverts(id) => self.reverts.get(&id).map(|n| Leaf::Reverts(id, *n)),
            LeafKey::Ended(id) => self.ended.contains(&id).then_some(Leaf::Ended(id)),
            LeafKey::Engine | LeafKey::Seen(_) | LeafKey::Watermark(..) => None,
        }
    }

    /// Appends the keys of the state's leaves changed since the last call,
    /// and forgets them. `false` if some were not kept: any leaf may have
    /// changed.
    pub(crate) fn take_changed(&mut self, out: &mut Vec<LeafKey>) -> bool {
        let parts = [
            keys(self.accounts.take_changed(), LeafKey::Account, out),
            keys(self.book.take_changed(), LeafKey::Resting, out),
            keys(self.delayed.take_changed(), LeafKey::Waiting, out),
            keys(self.pending.take_changed(), LeafKey::Pending, out),
            keys(self.reverts.take_changed(), LeafKey::Reverts, out),
            keys(self.ended.take_changed(), LeafKey::Ended, out),
        ];
        parts.iter().all(|kept| *kept)
    }
}

/// Appends `changed`'s keys as leaf keys; `false` if there are none kept.
pub(crate) fn keys<K>(
    changed: Option<BTreeSet<K>>,
    leaf: impl Fn(K) -> LeafKey,
    out: &mut Vec<LeafKey>,
) -> bool {
    match changed {
        Some(ks) => {
            out.extend(ks.into_iter().map(leaf));
            true
        }
        None => false,
    }
}

impl Seen {
    /// The seen-set's leaf with this key, if there is one.
    #[must_use]
    pub(crate) fn leaf(&self, key: LeafKey) -> Option<Leaf> {
        match key {
            LeafKey::Seen(k) => self.times(&k).map(|t| Leaf::Seen(k, t)),
            LeafKey::Watermark(a, s) => self.watermark(a, s).map(|w| Leaf::Watermark(a, s, w)),
            _ => None,
        }
    }
}

/// Root over `for_each`'s leaves, built from scratch, and how many there
/// were.
pub(crate) fn root_of_leaves(walk: impl FnOnce(&mut dyn FnMut(Leaf))) -> (Hash, u64) {
    let entries = entries(walk, |_| {});
    let n = len_u64(entries.len());
    (merkle::root_of(entries), n)
}

/// Each leaf's path and hash in walk order, hashed on threads a block at a
/// time; `look` sees every leaf first.
pub fn entries(
    walk: impl FnOnce(&mut dyn FnMut(Leaf)),
    mut look: impl FnMut(&Leaf),
) -> Vec<(Path, Hash)> {
    let mut entries = Vec::new();
    let mut block = Vec::with_capacity(HASH_BLOCK);
    walk(&mut |leaf: Leaf| {
        look(&leaf);
        block.push(leaf);
        if block.len() == HASH_BLOCK {
            entries.extend(par::map(&block, Leaf::entry));
            block.clear();
        }
    });
    entries.extend(par::map(&block, Leaf::entry));
    entries
}

/// Leaves hashed together on threads, so few are held at once.
const HASH_BLOCK: usize = 1 << 14;

/// A walk from a key's path up to the root. It ends at the key's own leaf
/// if the key is in the tree, else at another leaf or an empty subtree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// The key asked about.
    pub key: LeafKey,
    /// The leaf the walk ends at; `None` for an empty subtree.
    pub bottom: Option<Leaf>,
    /// Sibling hashes, bottom first.
    pub siblings: Vec<Hash>,
}

/// What a proof that checks out shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer<'a> {
    /// The key's leaf is in the tree.
    Present(&'a Leaf),
    /// No leaf with the key is in the tree.
    Absent,
}

impl Proof {
    /// Does the walk lead to `root`, and what does it show?
    #[must_use]
    pub fn check(&self, root: &Hash) -> Option<Answer<'_>> {
        let p = self.key.path();
        let bottom = self.bottom.as_ref().map(|l| (l.key().path(), l.hash()));
        let end = bottom.as_ref().map(|(q, h)| (q, *h));
        if !merkle::verify(root, &p, end, &self.siblings) {
            return None;
        }
        Some(match &self.bottom {
            Some(l) if l.key() == self.key => Answer::Present(l),
            _ => Answer::Absent,
        })
    }
}

/// The proof for `key` in `tree`, taking leaves from `leaf_of`. `None` if
/// `leaf_of` lacks the leaf the walk ends at.
pub(crate) fn prove_in(
    tree: &Tree<LeafKey>,
    key: LeafKey,
    leaf_of: impl Fn(LeafKey) -> Option<Leaf>,
) -> Option<Proof> {
    let (bottom, siblings) = tree.prove(&key.path());
    let bottom = match bottom {
        Some(k) => Some(leaf_of(k)?),
        None => None,
    };
    Some(Proof {
        key,
        bottom,
        siblings,
    })
}

/// Leaf unit tests: one encoding per leaf, the layout, and the key order.
#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
pub(crate) mod tests {
    use super::*;

    /// One leaf of each type, every field a different non-zero value.
    pub(crate) fn sample_leaves() -> Vec<Leaf> {
        vec![
            Leaf::Engine(EngineLeaf {
                next_input_seq: 11,
                next_priority: 12,
                next_fill: 13,
                next_checkpoint: 14,
                last_ts: Ts(15),
            }),
            Leaf::Account(
                AccountId(21),
                Account {
                    position: -22,
                    quote: i128::MAX - 23,
                    settled_position: 24,
                    settled_quote: i128::MIN + 25,
                },
            ),
            Leaf::Resting(
                OrderId(31),
                RestingOrder {
                    account: AccountId(32),
                    side: Side::Sell,
                    price: Price(33),
                    remaining: Qty(34),
                    priority: 35,
                    expiry_ts: Ts(36),
                    client_order_id: 37,
                },
            ),
            Leaf::Waiting(
                OrderId(41),
                DelayedOrder {
                    order: NewOrder {
                        account: AccountId(42),
                        signer: Signer::Liquidator,
                        side: Side::Sell,
                        kind: OrderKind::ReduceOnlyIoc,
                        price: Price(43),
                        qty: Qty(44),
                        creation_ts: Ts(45),
                        client_order_id: 46,
                        expiry_ts: Ts(47),
                    },
                    release_ts: Ts(48),
                },
            ),
            Leaf::Pending(
                FillId(71),
                PendingFill {
                    first_fill: FillId(72),
                    matched_ts: Ts(73),
                    maker_order: OrderId(74),
                    maker_account: AccountId(75),
                    taker_order: OrderId(76),
                    taker: NewOrder {
                        account: AccountId(77),
                        signer: Signer::Account,
                        side: Side::Buy,
                        kind: OrderKind::Limit,
                        price: Price(78),
                        qty: Qty(79),
                        creation_ts: Ts(80),
                        client_order_id: 81,
                        expiry_ts: Ts(82),
                    },
                    price: Price(83),
                    qty: Qty(84),
                },
            ),
            Leaf::Reverts(OrderId(91), 92),
            Leaf::Ended(OrderId(93)),
            Leaf::Seen(
                SeenKey {
                    account: AccountId(51),
                    stream: Stream::Cancels,
                    client_order_id: 52,
                },
                SeenTimes {
                    quota_from: Ts(53),
                    kept_from: Ts(54),
                },
            ),
            Leaf::Watermark(AccountId(61), Stream::LiquidatorOrders, Ts(62)),
        ]
    }

    #[test]
    fn leaves_round_trip_and_have_one_encoding() {
        for leaf in sample_leaves() {
            let bytes = leaf.to_bytes();
            assert_eq!(Leaf::from_bytes(&bytes), Some(leaf.clone()));
            // Cut short or extended: refused.
            for len in 0..bytes.len() {
                assert_eq!(Leaf::from_bytes(&bytes[..len]), None);
            }
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(Leaf::from_bytes(&longer), None);
            // Any one byte changed: refused, or a different leaf with a
            // different hash that re-encodes to the changed bytes.
            for i in 0..bytes.len() {
                let mut b = bytes.clone();
                b[i] ^= 0x40;
                if let Some(other) = Leaf::from_bytes(&b) {
                    assert_ne!(other, leaf);
                    assert_ne!(other.hash(), leaf.hash());
                    assert_eq!(other.to_bytes(), b);
                }
            }
        }
        // Unknown leaf type and bad codes are refused.
        assert_eq!(Leaf::from_bytes(&[0]), None);
        assert_eq!(Leaf::from_bytes(&[10]), None);
        let mut bad_stream = Leaf::Watermark(AccountId(1), Stream::Cancels, Ts(2)).to_bytes();
        bad_stream[9] = 0;
        assert_eq!(Leaf::from_bytes(&bad_stream), None);
    }

    /// The byte lengths in the module doc's table, from the field widths.
    #[test]
    fn leaves_have_the_documented_layout() {
        let lens: Vec<usize> = sample_leaves().iter().map(|l| l.to_bytes().len()).collect();
        // Type byte, then fixed-width fields; an order is 51 bytes.
        let order = 8 + 3 + 5 * 8;
        let want = [
            1 + 5 * 8,
            1 + 8 + 4 * 16,
            58,
            1 + 2 * 8 + order,
            1 + 8 * 8 + order,
            1 + 2 * 8,
            1 + 8,
            34,
            18,
        ];
        assert_eq!(lens, want);
        for (leaf, ty) in sample_leaves().iter().zip(1u8..) {
            assert_eq!(leaf.to_bytes()[0], ty);
        }
    }

    #[test]
    fn key_order_follows_the_type_codes() {
        let keys: Vec<LeafKey> = sample_leaves().iter().map(Leaf::key).collect();
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        assert!(LeafKey::Account(AccountId(9)) < LeafKey::Resting(OrderId(0)));
        assert!(LeafKey::Resting(OrderId(1)) < LeafKey::Resting(OrderId(2)));
        // Streams sort as their codes do.
        let streams = [
            Stream::AccountOrders,
            Stream::LiquidatorOrders,
            Stream::Cancels,
        ];
        assert!(streams
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].code() < w[1].code()));
    }

    #[test]
    fn every_leaf_starts_with_its_key() {
        for leaf in sample_leaves() {
            let mut key = Vec::new();
            leaf.key().encode(&mut key);
            assert!(leaf.to_bytes().starts_with(&key), "{leaf:?}");
            let mut r = Reader::new(&key, 0);
            assert_eq!(LeafKey::read(&mut r), Ok(leaf.key()));
            assert!(r.at_end());
        }
        // Different keys, different paths.
        let mut paths: Vec<Path> = sample_leaves().iter().map(|l| l.key().path()).collect();
        paths.push(LeafKey::Resting(OrderId(32)).path());
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), sample_leaves().len() + 1);
    }

    /// Across block boundaries: every leaf seen once, in walk order, and
    /// hashed as `Leaf::entry` hashes it.
    #[test]
    fn entries_hash_every_leaf_once_in_order() {
        for n in [0, 1, HASH_BLOCK - 1, HASH_BLOCK, 2 * HASH_BLOCK + 5] {
            let leaves: Vec<Leaf> = (0..n as u64).map(|i| Leaf::Ended(OrderId(i))).collect();
            let mut looked = Vec::new();
            let got = entries(
                |f| leaves.iter().cloned().for_each(f),
                |l| looked.push(l.key()),
            );
            assert_eq!(
                got,
                leaves.iter().map(Leaf::entry).collect::<Vec<_>>(),
                "n = {n}"
            );
            assert_eq!(looked, leaves.iter().map(Leaf::key).collect::<Vec<_>>());
        }
    }

    #[test]
    fn proofs_among_leaves() {
        let leaves = sample_leaves();
        let mut tree = Tree::default();
        for l in &leaves {
            tree.set(l.key().path(), Some((l.key(), l.hash())));
        }
        let (root, n) = root_of_leaves(|f| leaves.iter().cloned().for_each(f));
        assert_eq!((tree.root(), tree.len()), (root, n));
        let leaf_of = |k: LeafKey| leaves.iter().find(|l| l.key() == k).cloned();
        for l in &leaves {
            let p = prove_in(&tree, l.key(), leaf_of).unwrap();
            assert_eq!(p.check(&root), Some(Answer::Present(l)));
            assert_eq!(p.check(&merkle::empty_root()), None);
            // The same walk cannot claim another key's leaf.
            let other = Proof {
                key: LeafKey::Resting(OrderId(0)),
                ..p.clone()
            };
            assert_ne!(other.check(&root), Some(Answer::Present(l)));
        }
        for id in 0..20 {
            let absent = LeafKey::Resting(OrderId(id));
            let p = prove_in(&tree, absent, leaf_of).unwrap();
            assert_eq!(p.check(&root), Some(Answer::Absent));
        }
        // Without the bottom leaf, no proof.
        let key = leaves[1].key();
        assert_eq!(prove_in(&tree, key, |_| None), None);
    }
}
