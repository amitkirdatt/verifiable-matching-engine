//! The replay seen-set: every signed order and cancel that passed the
//! signature and window checks, with per-stream quotas and watermarks.

use std::collections::{BTreeMap, BTreeSet};

use crate::auth::WINDOW_PAST_NS;
use crate::event::RejectReason;
use crate::leaf::{keys, LeafKey};
use crate::state::Tracked;
use crate::types::{AccountId, Signer, Ts};

/// One of an account's three seen-set streams, each with its own quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stream {
    /// Orders signed by the account's own key.
    AccountOrders,
    /// Reduce-only orders the liquidator signed for the account.
    LiquidatorOrders,
    /// Cancels signed by the account.
    Cancels,
}

impl Stream {
    /// The stream's code in a Merkle leaf.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Stream::AccountOrders => 1,
            Stream::LiquidatorOrders => 2,
            Stream::Cancels => 3,
        }
    }

    /// The stream with this code, if any.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Stream> {
        match code {
            1 => Some(Stream::AccountOrders),
            2 => Some(Stream::LiquidatorOrders),
            3 => Some(Stream::Cancels),
            _ => None,
        }
    }

    /// The stream an order signed by `signer` belongs to.
    #[must_use]
    pub fn of_order(signer: Signer) -> Stream {
        match signer {
            Signer::Account => Stream::AccountOrders,
            Signer::Liquidator => Stream::LiquidatorOrders,
        }
    }
}

/// What the seen-set remembers: one client order id in one stream of one
/// account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SeenKey {
    /// The account the input is for.
    pub account: AccountId,
    /// Which of the account's streams.
    pub stream: Stream,
    /// The input's own client order id.
    pub client_order_id: u64,
}

/// The two times of one seen-set entry, each the start of a 5-minute span;
/// `quota_from <= kept_from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SeenTimes {
    /// The later of the recorded input's creation and arrival time. The
    /// entry counts against its stream's quota until 5 minutes after it.
    pub quota_from: Ts,
    /// Starts at `quota_from`; a duplicate refused as `Replayed` raises it
    /// to that duplicate's creation time. The id is blocked until 5 minutes after.
    pub kept_from: Ts,
}

/// The replay seen-set. Entries count toward their stream's quota for 5
/// minutes from `quota_from` and block their id for 5 minutes from `kept_from`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// Each entry and its two times.
    ids: Tracked<SeenKey, SeenTimes>,
    /// Every entry by `kept_from`, for dropping entries.
    by_time: BTreeSet<(Ts, SeenKey)>,
    /// The entries that still count against a quota, by `quota_from`.
    counted: BTreeSet<(Ts, SeenKey)>,
    /// How many entries of each stream are in `counted`.
    per_stream: BTreeMap<(AccountId, Stream), u64>,
    /// Entries kept per stream, counted or not; at most twice the quota.
    held: BTreeMap<(AccountId, Stream), u64>,
    watermark: Tracked<(AccountId, Stream), Ts>,
    watermark_by_time: BTreeSet<(Ts, (AccountId, Stream))>,
}

impl Seen {
    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// True if there are no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Is this id remembered?
    #[must_use]
    pub fn contains(&self, key: &SeenKey) -> bool {
        self.ids.contains_key(key)
    }

    /// Every entry, in key order. For tests and the auditor.
    pub fn ids(&self) -> impl Iterator<Item = &SeenKey> {
        self.ids.keys()
    }

    /// Every entry with its two times, in key order.
    pub fn entries(&self) -> impl Iterator<Item = (SeenKey, SeenTimes)> + '_ {
        self.ids.iter().map(|(k, t)| (*k, *t))
    }

    /// Every stream's watermark, in stream order.
    pub fn watermarks(&self) -> impl Iterator<Item = ((AccountId, Stream), Ts)> + '_ {
        self.watermark.iter().map(|(s, w)| (*s, *w))
    }

    /// The entry's two times, if it is remembered.
    #[must_use]
    pub(crate) fn times(&self, key: &SeenKey) -> Option<SeenTimes> {
        self.ids.get(key).copied()
    }

    /// Appends the keys of entries and watermarks changed since the last
    /// call, and forgets them. `false` if some were not kept.
    pub(crate) fn take_changed(&mut self, out: &mut Vec<LeafKey>) -> bool {
        let ids = keys(self.ids.take_changed(), LeafKey::Seen, out);
        let marks = keys(
            self.watermark.take_changed(),
            |(a, s)| LeafKey::Watermark(a, s),
            out,
        );
        ids && marks
    }

    /// The stream's quota watermark, if it has one.
    #[must_use]
    pub fn watermark(&self, account: AccountId, stream: Stream) -> Option<Ts> {
        self.watermark.get(&(account, stream)).copied()
    }

    /// Stops counting entries whose `quota_from` is before
    /// `now - WINDOW_PAST_NS`, and drops entries and watermarks below it.
    pub(crate) fn prune(&mut self, now: Ts) {
        let bound = Ts(now.0.saturating_sub(WINDOW_PAST_NS));
        while let Some(&(t, key)) = self.by_time.first() {
            if t >= bound {
                break;
            }
            self.by_time.pop_first();
            self.ids.remove(&key);
            let stream = (key.account, key.stream);
            if let Some(n) = self.held.get_mut(&stream) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.held.remove(&stream);
                }
            }
        }
        while let Some(&(t, key)) = self.counted.first() {
            if t >= bound {
                break;
            }
            self.counted.pop_first();
            let stream = (key.account, key.stream);
            if let Some(n) = self.per_stream.get_mut(&stream) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.per_stream.remove(&stream);
                }
            }
        }
        while let Some(&(w, stream)) = self.watermark_by_time.first() {
            if w >= bound {
                break;
            }
            self.watermark_by_time.pop_first();
            self.watermark.remove(&stream);
        }
    }

    /// Records `key`, created at `created` and arriving at `now`, or says
    /// why it may not be recorded. Call `prune` first with the event time.
    pub(crate) fn record(
        &mut self,
        key: SeenKey,
        created: Ts,
        now: Ts,
        quota: u64,
    ) -> Result<(), RejectReason> {
        if let Some(times) = self.ids.get_mut(&key) {
            // Keep the entry until the refused input has left its own
            // window too; the quota slot is not held longer.
            let old = times.kept_from;
            if created > old {
                times.kept_from = created;
                self.by_time.remove(&(old, key));
                self.by_time.insert((created, key));
            }
            return Err(RejectReason::Replayed);
        }
        let stream = (key.account, key.stream);
        let mark = self.watermark.get(&stream).copied();
        if mark.is_some_and(|w| created <= w) {
            return Err(RejectReason::TooManyRecentOrders);
        }
        let n = self.per_stream.get(&stream).copied().unwrap_or(0);
        let held = self.held.get(&stream).copied().unwrap_or(0);
        // A full quota, or as many kept entries as twice the quota.
        if n >= quota || held >= quota.saturating_mul(2) {
            // `mark` is below `created` here, so this raises it.
            if let Some(w) = mark {
                self.watermark_by_time.remove(&(w, stream));
            }
            self.watermark.insert(stream, created);
            self.watermark_by_time.insert((created, stream));
            return Err(RejectReason::TooManyRecentOrders);
        }
        let t = created.max(now);
        self.ids.insert(
            key,
            SeenTimes {
                quota_from: t,
                kept_from: t,
            },
        );
        self.by_time.insert((t, key));
        self.counted.insert((t, key));
        self.per_stream.insert(stream, n.saturating_add(1));
        self.held.insert(stream, held.saturating_add(1));
        Ok(())
    }

    /// Recounts the per-stream counts and checks every time index. For
    /// tests and the auditor.
    #[must_use]
    pub fn consistent(&self) -> bool {
        let mut counts: BTreeMap<(AccountId, Stream), u64> = BTreeMap::new();
        for (t, k) in &self.counted {
            if self.ids.get(k).map(|s| s.quota_from) != Some(*t) {
                return false;
            }
            let n = counts.entry((k.account, k.stream)).or_insert(0);
            *n = n.saturating_add(1);
        }
        if self.ids.values().any(|s| s.quota_from > s.kept_from) {
            return false;
        }
        let mut held: BTreeMap<(AccountId, Stream), u64> = BTreeMap::new();
        for k in self.ids.keys() {
            let n = held.entry((k.account, k.stream)).or_insert(0);
            *n = n.saturating_add(1);
        }
        if held != self.held {
            return false;
        }
        let kept: BTreeMap<SeenKey, Ts> = self.ids.iter().map(|(k, s)| (*k, s.kept_from)).collect();
        let indexed: BTreeMap<SeenKey, Ts> = self.by_time.iter().map(|(t, k)| (*k, *t)).collect();
        let marks: BTreeMap<(AccountId, Stream), Ts> = self
            .watermark_by_time
            .iter()
            .map(|(w, s)| (*s, *w))
            .collect();
        counts == self.per_stream
            && indexed == kept
            && self.by_time.len() == self.ids.len()
            && marks == *self.watermark
            && self.watermark_by_time.len() == self.watermark.len()
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::auth::WINDOW_FUTURE_NS;

    fn key(account: u64, stream: Stream, coid: u64) -> SeenKey {
        SeenKey {
            account: AccountId(account),
            stream,
            client_order_id: coid,
        }
    }

    /// An input refused as `Replayed` is never accepted later, even if it
    /// was created after the entry it collided with.
    #[test]
    fn a_replayed_refusal_stays_final_while_the_refused_input_is_in_its_window() {
        let mut s = Seen::default();
        let a = key(1, Stream::LiquidatorOrders, 2);
        // The first input is created at 0; a second with the same id is
        // created 5 s later (the future edge) and refused.
        assert_eq!(s.record(a, Ts(0), Ts(0), 10), Ok(()));
        let later = Ts(WINDOW_FUTURE_NS);
        assert_eq!(s.record(a, later, Ts(0), 10), Err(RejectReason::Replayed));
        // Just after the first entry's window ends, the refused input is
        // still inside its own: it must still be refused.
        let now = Ts(WINDOW_PAST_NS + 1);
        s.prune(now);
        assert_eq!(s.record(a, later, now, 10), Err(RejectReason::Replayed));
        assert!(s.consistent());
    }

    #[test]
    fn a_refused_duplicate_keeps_its_id_blocked_but_frees_the_quota_on_time() {
        // Keeping a refusal final must not hold the stream's quota slot past
        // the accepted input's own time.
        let min = 60_000_000_000;
        let mut s = Seen::default();
        let a = key(1, Stream::AccountOrders, 1);
        let b = key(1, Stream::AccountOrders, 2);
        assert_eq!(s.record(a, Ts(0), Ts(0), 1), Ok(()));
        // A retry of id 1, re-signed 4 minutes later, is refused.
        let retry = Ts(4 * min);
        assert_eq!(s.record(a, retry, retry, 1), Err(RejectReason::Replayed));
        // At 6 minutes the first input's slot is free: id 2 is accepted ...
        let six = Ts(6 * min);
        s.prune(six);
        assert_eq!(s.record(b, six, six, 1), Ok(()));
        assert!(s.consistent());
        // ... while id 1 stays blocked until the retry leaves its window.
        let end = Ts(4 * min + WINDOW_PAST_NS);
        s.prune(end);
        assert!(s.contains(&a));
        assert_eq!(s.record(a, retry, end, 1), Err(RejectReason::Replayed));
        s.prune(Ts(end.0 + 1));
        assert!(!s.contains(&a));
        assert!(s.consistent());
    }

    #[test]
    fn ids_kept_alive_by_duplicates_cap_a_stream_at_twice_its_quota() {
        // An entry kept only to block an id no longer counts against the
        // quota; each stream holds at most 2 × quota entries.
        let min = 60_000_000_000;
        let mut s = Seen::default();
        let id = |c| key(1, Stream::AccountOrders, c);
        let at = |m: u64| Ts(m * min);
        let record = |s: &mut Seen, k, m| {
            s.prune(at(m));
            let r = s.record(k, at(m), at(m), 1);
            assert!(s.len() <= 2 && s.consistent());
            r
        };
        assert_eq!(record(&mut s, id(1), 0), Ok(()));
        assert_eq!(record(&mut s, id(1), 4), Err(RejectReason::Replayed));
        assert_eq!(record(&mut s, id(2), 6), Ok(()));
        assert_eq!(record(&mut s, id(1), 8), Err(RejectReason::Replayed));
        assert_eq!(record(&mut s, id(2), 10), Err(RejectReason::Replayed));
        // Neither entry counts any more, but both are kept: id 3 would be
        // a third entry, so it is refused for the quota, finally.
        assert_eq!(
            record(&mut s, id(3), 12),
            Err(RejectReason::TooManyRecentOrders)
        );
        assert_eq!(
            record(&mut s, id(4), 12),
            Err(RejectReason::TooManyRecentOrders)
        );
        // Once id 1 is dropped, a later id fits again.
        assert_eq!(record(&mut s, id(5), 14), Ok(()));
    }

    #[test]
    fn seen_set_rejects_repeats_caps_each_stream_and_prunes_exactly() {
        let mut s = Seen::default();
        let t = Ts(100);
        let a = key(1, Stream::AccountOrders, 5);
        let liq = key(1, Stream::LiquidatorOrders, 5);
        let can = key(1, Stream::Cancels, 5);
        assert_eq!(s.record(a, t, t, 2), Ok(()));
        assert_eq!(s.record(a, t, t, 2), Err(RejectReason::Replayed));
        // The same id in the other streams is a different key, each with
        // its own quota.
        assert_eq!(s.record(liq, t, t, 2), Ok(()));
        assert_eq!(s.record(can, t, t, 2), Ok(()));
        assert_eq!(
            s.record(key(1, Stream::AccountOrders, 6), Ts(200), Ts(200), 2),
            Ok(())
        );
        // The order stream is full; the cancel stream is not.
        assert_eq!(
            s.record(key(1, Stream::AccountOrders, 7), Ts(200), Ts(200), 2),
            Err(RejectReason::TooManyRecentOrders)
        );
        assert_eq!(
            s.record(key(1, Stream::Cancels, 6), Ts(200), Ts(200), 2),
            Ok(())
        );
        // Another account is unaffected by account 1's quota.
        assert_eq!(
            s.record(key(2, Stream::AccountOrders, 7), Ts(200), Ts(200), 2),
            Ok(())
        );
        assert!(s.consistent());
        // At now = 100 + window, entries from 100 are exactly at the bound
        // and stay; one ns later they go.
        s.prune(Ts(100 + WINDOW_PAST_NS));
        assert!(s.contains(&a));
        s.prune(Ts(101 + WINDOW_PAST_NS));
        assert!(!s.contains(&a) && !s.contains(&liq) && !s.contains(&can));
        assert_eq!(s.len(), 3);
        assert!(s.consistent());
        // The freed quota can be used again, by an order created after the
        // refused one.
        assert_eq!(
            s.record(key(1, Stream::AccountOrders, 8), Ts(201), Ts(201), 2),
            Ok(())
        );
    }

    /// A quota refusal is final: the refused input, and any other of its
    /// stream created no later, stays refused until outside the window.
    #[test]
    fn quota_refusal_is_final() {
        let mut s = Seen::default();
        let st = Stream::AccountOrders;
        assert_eq!(s.record(key(1, st, 1), Ts(100), Ts(100), 1), Ok(()));
        let refused = key(1, st, 2);
        assert_eq!(
            s.record(refused, Ts(150), Ts(150), 1),
            Err(RejectReason::TooManyRecentOrders)
        );
        assert_eq!(s.watermark(AccountId(1), st), Some(Ts(150)));
        // Entry 1 is pruned; the refused input is still in the window.
        let now = Ts(101 + WINDOW_PAST_NS);
        s.prune(now);
        assert!(s.is_empty());
        assert_eq!(
            s.record(refused, Ts(150), now, 1),
            Err(RejectReason::TooManyRecentOrders)
        );
        assert_eq!(
            s.record(key(1, st, 3), Ts(149), now, 1),
            Err(RejectReason::TooManyRecentOrders)
        );
        // Other streams and later creation times are not affected.
        assert_eq!(
            s.record(key(1, Stream::Cancels, 3), Ts(149), now, 1),
            Ok(())
        );
        assert_eq!(s.record(key(1, st, 4), Ts(151), now, 1), Ok(()));
        assert!(s.consistent());
        // Once the watermark is below the window it is dropped.
        s.prune(Ts(150 + WINDOW_PAST_NS));
        assert_eq!(s.watermark(AccountId(1), st), Some(Ts(150)));
        s.prune(Ts(151 + WINDOW_PAST_NS));
        assert_eq!(s.watermark(AccountId(1), st), None);
        assert!(s.consistent());
    }

    /// An entry stays 5 minutes after its arrival even if it was created
    /// earlier.
    #[test]
    fn entries_are_kept_from_arrival_not_only_creation() {
        let mut s = Seen::default();
        let k = key(1, Stream::AccountOrders, 1);
        let created = Ts(1_000);
        let arrived = Ts(1_000 + WINDOW_PAST_NS);
        assert_eq!(s.record(k, created, arrived, 1), Ok(()));
        s.prune(Ts(arrived.0 + WINDOW_PAST_NS));
        assert!(s.contains(&k));
        s.prune(Ts(arrived.0 + WINDOW_PAST_NS + 1));
        assert!(!s.contains(&k));
        // An order created in the future is kept from its creation time.
        let future = Ts(arrived.0 + WINDOW_FUTURE_NS);
        assert_eq!(s.record(k, future, arrived, 1), Ok(()));
        s.prune(Ts(future.0 + WINDOW_PAST_NS));
        assert!(s.contains(&k));
    }
}
