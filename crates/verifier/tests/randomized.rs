//! Randomized input tests with `proptest`, each log checked by the auditor
//! after every event. Cases: `PROPTEST_CASES`; seed: `PROPTEST_RNG_SEED`.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use vme_engine::auth::{sign_cancel, sign_order};
use vme_engine::codec::{
    decode_commit_log, decode_input_log, decode_proof, decode_quotes, encode_commit_log,
    encode_input_log, encode_output_log, encode_proof, encode_quotes, parse_hex32, FORMAT_VERSION,
};
use vme_engine::commit::{
    full_root, genesis, link, prove, sign_commit, standing, Commit, Standing,
};
use vme_engine::leaf::{Answer, EngineLeaf, Leaf, LeafKey};
use vme_engine::sim::{measure, parse_allow_list, sign_quote};
use vme_engine::{
    replay, replay_with, test_keys, AccountId, CancelOrder, Config, Domain, Engine, Fault, FillId,
    InputBody, InputEvent, NewOrder, OrderKind, OutputEvent, Price, Qty, RevertReason,
    SelfTradePolicy, Side, Sig, Signer, Ts, ValidHeader,
};
use vme_verifier::audit::{Auditor, Coverage};
use vme_verifier::sim::{admit, SimCheck};
use vme_verifier::verify::{verify, CommitLog, Failure, Options};

/// Applies `ev` to `eng`, audits the outputs, and compares the whole engine
/// state with the auditor's. A violation fails the test.
fn step(audit: &mut Auditor, eng: &mut Engine, ev: &InputEvent) {
    let seq = eng.next_input_seq();
    let mut out = Vec::new();
    eng.apply(ev, &mut out);
    audit
        .observe(seq, ev, &out)
        .and_then(|()| audit.compare(seq, eng))
        .unwrap_or_else(|v| panic!("auditor: {v}"));
}

// ------------------------------------------------------------ generators

const BUMPS: [u64; 3] = [0, 100, 500];

/// Signing domain of every generated log.
const DOMAIN: Domain = Domain {
    deployment_id: 1,
    market_id: 1,
};

/// Accounts the generator uses. 7 is never registered.
const ACCOUNTS: u64 = 7;

/// The window and lifetime limits.
const PAST_NS: u64 = 300_000_000_000;
const FUTURE_NS: u64 = 5_000_000_000;
const LIFETIME_NS: u64 = 30 * 24 * 3_600 * 1_000_000_000;

/// Small market: prices around 100, max price 1000, max qty 10, often small
/// caps, and a registry of accounts 1..=n with n at most 6.
fn arb_header() -> impl Strategy<Value = ValidHeader> {
    (
        prop::sample::select(BUMPS.to_vec()),
        0u8..4,
        prop_oneof![3 => 4u64..=40, 1 => 1u64..=3],
        prop_oneof![3 => Just(1_000u64), 1 => 1u64..=4],
        prop_oneof![3 => Just(3u64), 1 => 1u64..=2],
        prop_oneof![3 => Just(100u64), 1 => 1u64..=4],
        prop_oneof![2 => Just(0u64), 1 => 1u64..=3],
        prop_oneof![3 => Just(1_000u64), 1 => 1u64..=3],
    )
        .prop_map(
            |(bump, stp, open, pending, reverts, accounts, per, recent)| {
                let config = Config {
                    max_price: Price(1_000),
                    max_qty: Qty(10),
                    speed_bump_ns: bump,
                    self_trade: SelfTradePolicy::from_code(stp).unwrap(),
                    max_open_orders: open,
                    max_pending_fills: pending,
                    max_reverts: reverts,
                    // 0 means "same as the global cap".
                    max_open_orders_per_account: if per == 0 { open } else { per.min(open) },
                    max_recent_orders_per_key: recent,
                };
                let registered: Vec<u64> = (1..=accounts.min(6)).collect();
                test_keys::header(config, DOMAIN, &registered)
                    .validate()
                    .unwrap()
            },
        )
}

fn arb_side() -> impl Strategy<Value = Side> {
    prop_oneof![Just(Side::Buy), Just(Side::Sell)]
}

/// How a signed input is made, before its time is known.
#[derive(Clone, Copy, Debug)]
struct Signing {
    /// 0: now. 1: a little earlier. 2: just past the window, 3: in the
    /// future. 4 and 5: exactly on the window's past and future edges.
    created: u8,
    /// `None`: a fresh client order id. `Some(n)`: one of a few small ids
    /// shared by every input of the account.
    coid: Option<u64>,
    /// 0: long-lived. 1: expires soon. 2: bad lifetime.
    expiry: u8,
    /// A short lifetime, in ns.
    life: u64,
    /// Corrupt one signature byte.
    corrupt: bool,
}

fn arb_signing() -> impl Strategy<Value = Signing> {
    (
        prop_oneof![
            20 => Just(0u8),
            4 => Just(1u8),
            1 => Just(2u8),
            1 => Just(3u8),
            1 => Just(4u8),
            1 => Just(5u8),
        ],
        prop_oneof![12 => Just(None), 1 => (0u64..3).prop_map(Some)],
        prop_oneof![14 => Just(0u8), 4 => Just(1u8), 1 => Just(2u8)],
        1u64..2_000,
        prop_oneof![30 => Just(false), 1 => Just(true)],
    )
        .prop_map(|(created, coid, expiry, life, corrupt)| Signing {
            created,
            coid,
            expiry,
            life,
            corrupt,
        })
}

/// One generated step, before signing.
#[derive(Clone, Debug)]
enum Step {
    Order {
        account: u64,
        liquidator: bool,
        side: Side,
        kind: OrderKind,
        price: u64,
        qty: u64,
        signing: Signing,
    },
    Cancel {
        account: u64,
        /// `Ok(n)`: client order id `n` if `n < 3`, else `100 + n`.
        /// `Err(k)`: the order placed `k + 1` inputs ago.
        target: Result<u64, usize>,
        signing: Signing,
    },
    /// Send an earlier signed order or cancel again, unchanged (a replay).
    Repeat(prop::sample::Index),
    /// The same, for one of the last four.
    RepeatRecent(usize),
    /// A burst of validly signed IOCs from one account at one time.
    IocBurst {
        account: u64,
        side: Side,
        n: u64,
    },
    Plain(InputBody),
}

fn arb_step() -> impl Strategy<Value = Step> {
    let kind = prop_oneof![
        6 => Just(OrderKind::Limit),
        2 => Just(OrderKind::Ioc),
        2 => Just(OrderKind::ReduceOnlyIoc),
        2 => Just(OrderKind::PostOnly),
    ];
    let price = prop_oneof![20 => 95u64..=105, 1 => Just(0u64), 1 => Just(1_001u64)];
    let qty = prop_oneof![20 => 1u64..=6, 1 => Just(0u64), 1 => Just(11u64)];
    let account = prop_oneof![20 => 1u64..=6, 1 => Just(ACCOUNTS)];
    // The liquidator signs reduce-only orders 3 times in 4.
    let liquidator = prop_oneof![
        8 => Just(None),
        3 => Just(Some(OrderKind::ReduceOnlyIoc)),
        1 => Just(Some(OrderKind::Limit)),
    ];
    let order = (
        account.clone(),
        liquidator,
        arb_side(),
        kind,
        price,
        qty,
        arb_signing(),
    )
        .prop_map(
            |(account, liquidator, side, kind, price, qty, signing)| Step::Order {
                account,
                liquidator: liquidator.is_some(),
                side,
                kind: liquidator.unwrap_or(kind),
                price,
                qty,
                signing,
            },
        );
    let target = prop_oneof![(0u64..150).prop_map(Ok), (0usize..4).prop_map(Err)];
    let cancel =
        (account, target, arb_signing()).prop_map(|(account, target, signing)| Step::Cancel {
            account,
            target,
            signing,
        });
    prop_oneof![
        24 => order,
        6 => cancel,
        2 => any::<prop::sample::Index>().prop_map(Step::Repeat),
        2 => (0usize..4).prop_map(Step::RepeatRecent),
        2 => Just(Step::Plain(InputBody::Tick)),
        3 => Just(Step::Plain(InputBody::Checkpoint)),
        4 => arb_fill().prop_map(|fill| Step::Plain(InputBody::Finalize { fill })),
        4 => (arb_fill(), prop_oneof![Just(Fault::Maker), Just(Fault::Taker)])
            .prop_map(|(fill, at_fault)| Step::Plain(InputBody::Rollback { fill, at_fault })),
        1 => (1u64..=6, arb_side(), 2u64..=4)
            .prop_map(|(account, side, n)| Step::IocBurst { account, side, n }),
    ]
}

/// A fill id: mostly an early one, so often still pending.
fn arb_fill() -> impl Strategy<Value = FillId> {
    prop_oneof![4 => 0u64..3, 1 => 0u64..12].prop_map(FillId)
}

/// How time moves between events: mostly forward a little, often not at
/// all or by exactly a speed bump, rarely by the window or backwards.
fn arb_dt() -> impl Strategy<Value = Option<u64>> {
    prop_oneof![
        20 => (1u64..300).prop_map(Some),
        5 => Just(Some(0)),
        3 => prop::sample::select(BUMPS[1..].to_vec()).prop_map(Some),
        1 => Just(Some(PAST_NS)),
        1 => Just(Some(PAST_NS + 1)),
        1 => Just(None),
    ]
}

/// Signs an order or cancel at time `ts` as `s` says. `fresh` hands out
/// client order ids.
fn sign(ts: u64, s: Signing, fresh: &mut u64, body: InputBody) -> InputBody {
    let created = match s.created {
        0 => ts,
        1 => ts.saturating_sub(s.life),
        2 => ts.saturating_sub(PAST_NS + 1),
        3 => ts.saturating_add(FUTURE_NS + 1),
        4 => ts.saturating_sub(PAST_NS),
        _ => ts.saturating_add(FUTURE_NS),
    };
    let coid = s.coid.unwrap_or_else(|| {
        *fresh += 1;
        100 + *fresh
    });
    let flip = |mut sig: Sig| {
        if s.corrupt {
            sig.0[(coid % 64) as usize] ^= 1;
        }
        sig
    };
    match body {
        InputBody::NewOrder(o, _) => {
            let expiry = match s.expiry {
                0 => created.saturating_add(LIFETIME_NS),
                1 => created.saturating_add(s.life),
                _ => created.saturating_add(LIFETIME_NS + s.life),
            };
            let o = NewOrder {
                creation_ts: Ts(created),
                client_order_id: coid,
                expiry_ts: Ts(expiry),
                ..o
            };
            let key = match o.signer {
                Signer::Account => test_keys::account(o.account.0),
                Signer::Liquidator => test_keys::liquidator(),
            };
            InputBody::NewOrder(o, flip(sign_order(&key, DOMAIN, &o)))
        }
        InputBody::Cancel(c, _) => {
            let c = CancelOrder {
                creation_ts: Ts(created),
                client_order_id: coid,
                ..c
            };
            let key = test_keys::account(c.account.0);
            InputBody::Cancel(c, flip(sign_cancel(&key, DOMAIN, &c)))
        }
        other => other,
    }
}

/// An order for `sign` to fill in: it sets the times, id and signature.
fn unsigned_order(
    account: u64,
    signer: Signer,
    side: Side,
    kind: OrderKind,
    price: u64,
    qty: u64,
) -> InputBody {
    let o = NewOrder {
        account: AccountId(account),
        signer,
        side,
        kind,
        price: Price(price),
        qty: Qty(qty),
        creation_ts: Ts(0),
        client_order_id: 0,
        expiry_ts: Ts(0),
    };
    InputBody::NewOrder(o, Sig([0; 64]))
}

fn arb_events() -> impl Strategy<Value = Vec<InputEvent>> {
    prop::collection::vec((arb_dt(), arb_step()), 0..150).prop_map(|steps| {
        let mut now = 1_000u64;
        let mut fresh = 0u64;
        let mut signed: Vec<InputBody> = Vec::new();
        let mut events = Vec::new();
        for (dt, step) in steps {
            let ts = match dt {
                Some(d) => {
                    now += d;
                    now
                }
                None => now - 50,
            };
            // The inputs this step sends, all at `ts`.
            let bodies = match step {
                Step::Order {
                    account,
                    liquidator,
                    side,
                    kind,
                    price,
                    qty,
                    signing,
                } => {
                    let signer = if liquidator {
                        Signer::Liquidator
                    } else {
                        Signer::Account
                    };
                    let o = unsigned_order(account, signer, side, kind, price, qty);
                    vec![sign(ts, signing, &mut fresh, o)]
                }
                Step::IocBurst { account, side, n } => {
                    let valid = Signing {
                        created: 0,
                        coid: None,
                        expiry: 0,
                        life: 1,
                        corrupt: false,
                    };
                    let o = unsigned_order(account, Signer::Account, side, OrderKind::Ioc, 100, 1);
                    (0..n).map(|_| sign(ts, valid, &mut fresh, o)).collect()
                }
                Step::Cancel {
                    account,
                    target,
                    signing,
                } => {
                    // A cancel of a recent order comes from that order's
                    // account.
                    let (target, account) = match target {
                        Ok(n) if n < 3 => (n, account),
                        Ok(n) => (100 + n, account),
                        Err(k) => {
                            let i = events.len().saturating_sub(k + 1);
                            match events.get(i) {
                                Some(InputEvent {
                                    body: InputBody::NewOrder(o, _),
                                    ..
                                }) => (o.client_order_id, o.account.0),
                                _ => (0, account),
                            }
                        }
                    };
                    let c = CancelOrder {
                        account: AccountId(account),
                        target_client_order_id: target,
                        creation_ts: Ts(0),
                        client_order_id: 0,
                    };
                    let c = InputBody::Cancel(c, Sig([0; 64]));
                    vec![sign(ts, signing, &mut fresh, c)]
                }
                Step::Repeat(i) if !signed.is_empty() => vec![signed[i.index(signed.len())]],
                Step::RepeatRecent(k) if k < signed.len() => vec![signed[signed.len() - 1 - k]],
                Step::Repeat(_) | Step::RepeatRecent(_) => vec![InputBody::Tick],
                Step::Plain(b) => vec![b],
            };
            for body in bodies {
                if matches!(body, InputBody::NewOrder(..) | InputBody::Cancel(..)) {
                    signed.push(body);
                }
                events.push(InputEvent { ts: Ts(ts), body });
            }
        }
        events
    })
}

/// Checks a commit's root, leaves and proofs against the engine; returns
/// the engine leaf.
fn check_commit_against_engine(eng: &Engine, c: &Commit) -> EngineLeaf {
    let mut leaves = Vec::new();
    eng.for_each_leaf(|l| leaves.push(l));
    assert_eq!(c.leaf_count, leaves.len() as u64);
    assert!(leaves.windows(2).all(|w| w[0].key() < w[1].key()));
    // The kept tree's root is the one rebuilt from every leaf.
    assert_eq!(full_root(eng), (c.root, c.leaf_count));

    let (mut accounts, mut book, mut waiting) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let (mut seen, mut marks, mut engine_leaf) = (BTreeMap::new(), BTreeMap::new(), None);
    let (mut pending, mut reverts) = (BTreeMap::new(), BTreeMap::new());
    let mut ended = BTreeSet::new();
    for l in &leaves {
        assert_eq!(Leaf::from_bytes(&l.to_bytes()).as_ref(), Some(l));
        match l.clone() {
            Leaf::Engine(e) => assert!(engine_leaf.replace(e).is_none()),
            Leaf::Account(id, a) => assert!(accounts.insert(id, a).is_none()),
            Leaf::Resting(id, o) => assert!(book.insert(id, o).is_none()),
            Leaf::Waiting(id, d) => assert!(waiting.insert(id, d).is_none()),
            Leaf::Pending(id, f) => assert!(pending.insert(id, f).is_none()),
            Leaf::Reverts(id, n) => assert!(reverts.insert(id, n).is_none()),
            Leaf::Ended(id) => assert!(ended.insert(id)),
            Leaf::Seen(k, t) => {
                assert!(t.quota_from <= t.kept_from);
                assert!(seen.insert(k, t).is_none());
            }
            Leaf::Watermark(a, s, t) => assert!(marks.insert((a, s), t).is_none()),
        }
    }
    let st = eng.state();
    assert_eq!(accounts, *st.accounts);
    assert_eq!(
        book,
        st.book
            .orders()
            .map(|(id, o)| (id, *o))
            .collect::<BTreeMap<_, _>>()
    );
    assert_eq!(waiting, *st.delayed);
    assert_eq!(pending, *st.pending);
    assert_eq!(reverts, *st.reverts);
    assert_eq!(ended, *st.ended);
    assert!(pending.keys().copied().eq(eng.pending_fills()));
    assert_eq!(seen, eng.seen().entries().collect::<BTreeMap<_, _>>());
    for ((a, s), t) in &marks {
        assert_eq!(eng.seen().watermark(*a, *s), Some(*t));
    }
    assert_eq!(marks.len(), eng.seen().watermarks().count());
    let e = engine_leaf.unwrap();
    assert_eq!(e.next_input_seq, eng.next_input_seq());
    assert_eq!(e.next_input_seq, c.input_seq + 1);
    assert_eq!(e.last_ts, eng.last_ts());
    assert_eq!(e.next_checkpoint, eng.next_checkpoint());
    assert_eq!(e.next_checkpoint, c.checkpoint + 1);
    // Settled balances are live ones less the pending fills.
    let mut settled: BTreeMap<AccountId, (i128, i128)> = st
        .accounts
        .iter()
        .map(|(id, a)| (*id, (a.position, a.quote)))
        .collect();
    for f in st.pending.values() {
        let (buyer, seller) = f.buyer_seller();
        let notional = i128::from(f.price.0) * i128::from(f.qty.0);
        let q = i128::from(f.qty.0);
        let b = settled.get_mut(&buyer).unwrap();
        *b = (b.0 - q, b.1 + notional);
        let s = settled.get_mut(&seller).unwrap();
        *s = (s.0 + q, s.1 - notional);
    }
    for (id, a) in &st.accounts {
        assert_eq!(settled[id], (a.settled_position, a.settled_quote));
    }

    // Proofs for the first, the last and a spread of leaves between.
    let n = leaves.len();
    for i in (0..n).step_by(n / 8 + 1).chain([n - 1]) {
        let p = prove(eng, c.input_seq, leaves[i].key()).unwrap();
        assert_eq!(p.check(c), Some(Answer::Present(&leaves[i])));
        let mut other = c.root;
        other[0] ^= 1;
        assert_eq!(p.check(&Commit { root: other, ..*c }), None);
    }
    // Keys with no leaf: an order and a fill not made yet, an account
    // never seen.
    for key in [
        LeafKey::Resting(vme_engine::OrderId(e.next_input_seq)),
        LeafKey::Pending(vme_engine::FillId(e.next_fill)),
        LeafKey::Account(AccountId(u64::MAX)),
    ] {
        let p = prove(eng, c.input_seq, key).unwrap();
        assert_eq!(p.check(c), Some(Answer::Absent), "{key:?}");
    }
    e
}

fn audit_all(header: &ValidHeader, events: &[InputEvent]) -> Coverage {
    let mut eng = Engine::new(header);
    let mut audit = Auditor::new(header.header());
    for ev in events {
        step(&mut audit, &mut eng, ev);
    }
    audit.coverage()
}

// ------------------------------------------------------------ properties

proptest! {
    // Failing cases are saved here and re-run first on every later run.
    // `default()` still reads PROPTEST_CASES and PROPTEST_RNG_SEED.
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
            "tests/proptest-regressions/randomized.txt",
        ))),
        ..ProptestConfig::default()
    })]

    /// The auditor's checks after every event on random logs, then engine
    /// state = audit state.
    #[test]
    fn invariants_hold_on_random_logs(header in arb_header(), events in arb_events()) {
        audit_all(&header, &events);
    }

    /// Same bytes in, same bytes out; the log round-trips; replay from bytes
    /// equals applying the events directly, or checking them all first.
    #[test]
    fn replay_is_deterministic(header in arb_header(), events in arb_events()) {
        let bytes = encode_input_log(&header, &events);
        let (decoded, recs) = decode_input_log(&bytes).unwrap();
        prop_assert_eq!(&decoded, &header);
        prop_assert_eq!(recs.collect::<Result<Vec<_>, _>>().unwrap(), events.clone());

        let a = replay(&bytes).unwrap();
        let b = replay(&bytes).unwrap();
        prop_assert_eq!(encode_output_log(&a.output), encode_output_log(&b.output));
        prop_assert_eq!(a.engine.state(), b.engine.state());

        let mut eng = Engine::new(&header);
        let mut out = Vec::new();
        for e in &events {
            eng.apply(e, &mut out);
        }
        prop_assert_eq!(&out, &a.output);

        let checker = Engine::new(&header);
        let checked: Vec<_> = events.iter().map(|e| checker.check(e)).collect();
        let mut eng = Engine::new(&header);
        let mut out = Vec::new();
        for c in &checked {
            eng.apply_checked(c, &mut out);
        }
        prop_assert_eq!(out, a.output);
        prop_assert_eq!(eng.state(), a.engine.state());
    }

    /// Random bytes over a valid header: never panics, and a header that
    /// still decodes is valid and re-encodes to the same bytes.
    #[test]
    fn mutated_headers_are_refused_or_canonical(
        header in arb_header(),
        flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6),
    ) {
        let mut bytes = encode_input_log(&header, &[]);
        let len = bytes.len();
        for (i, b) in flips {
            let at = i.index(len);
            bytes[at] = b;
        }
        match decode_input_log(&bytes) {
            Err(e) => prop_assert!(e.offset <= len as u64, "{e:?} outside the header"),
            Ok((h, _)) => {
                prop_assert!(h.header().validate().is_ok());
                let again = encode_input_log(&h, &[]);
                prop_assert!(bytes.starts_with(&again), "header has two encodings");
            }
        }
    }

    /// Arbitrary bytes never panic the decoder (mostly header rejection).
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
        let _ = replay(&bytes);
    }

    /// Commits on random logs: chain heads, roots, leaves, proofs and
    /// `standing` agree with the engine and with what happens later.
    #[test]
    fn commits_cover_the_state_and_both_logs(header in arb_header(), events in arb_events()) {
        let bytes = encode_input_log(&header, &events);
        let mut engine_leaves = Vec::new();
        let r = replay_with(&bytes, |s| {
            let (Some(c), eng) = (s.commit, s.engine) else {
                return;
            };
            engine_leaves.push(check_commit_against_engine(eng, c));
        })
        .unwrap();

        // The chain, recomputed from the logs.
        let (_, mut recs) = decode_input_log(&bytes).unwrap();
        let mut head = genesis(recs.header_bytes());
        let mut heads = Vec::new();
        let mut seq = 0u64;
        while let Some((Ok(_), rec)) = recs.next_with_bytes() {
            let mut out = Vec::new();
            for o in r.output.iter().filter(|o| o.input_seq == seq) {
                out.extend_from_slice(&encode_output_log(std::slice::from_ref(o))[5..]);
            }
            head = link(&head, rec, &out);
            heads.push(head);
            seq += 1;
        }
        prop_assert_eq!(head, r.chain_head);

        // One commit per checkpoint, numbered as the outputs name it.
        let checkpoints: Vec<_> = r.output.iter().filter_map(|o| match o.event {
            OutputEvent::Checkpointed { checkpoint } => Some((o.input_seq, checkpoint)),
            _ => None,
        }).collect();
        prop_assert_eq!(checkpoints.len(), r.commits.len());
        for (c, (s, n)) in r.commits.iter().zip(&checkpoints) {
            prop_assert_eq!((c.input_seq, c.checkpoint), (*s, *n));
            prop_assert_eq!(c.chain_head, heads[*s as usize]);
        }

        // The engine leaf's counters are past every id the outputs used.
        for (c, e) in r.commits.iter().zip(&engine_leaves) {
            for o in r.output.iter().take_while(|o| o.input_seq <= c.input_seq) {
                match o.event {
                    OutputEvent::Trade(t) => prop_assert!(t.fill.0 < e.next_fill),
                    OutputEvent::Rested { priority, .. } => prop_assert!(priority < e.next_priority),
                    _ => {}
                }
            }
        }

        // `standing`, against each fill's one decision, if any, which comes
        // after the fill (a release can make one the same input decides).
        let mut trades = BTreeMap::new();
        let mut decided = BTreeMap::new();
        for o in &r.output {
            match o.event {
                OutputEvent::Trade(t) => prop_assert!(trades.insert(t.fill, (o.input_seq, t)).is_none()),
                OutputEvent::FillFinalized { fill } => {
                    prop_assert!(decided.insert(fill, (o.input_seq, None)).is_none());
                }
                OutputEvent::FillRolledBack { fill, reason } => {
                    prop_assert!(decided.insert(fill, (o.input_seq, Some(reason))).is_none());
                }
                _ => {}
            }
        }
        for (fill, (seq, _)) in &decided {
            prop_assert!(trades.get(fill).is_some_and(|(at, _)| at <= seq));
        }
        for fill in trades.keys() {
            let want = match decided.get(fill) {
                None => Standing::Pending,
                Some((at_seq, None)) => Standing::Final { at_seq: *at_seq },
                Some((at_seq, Some(reason))) => Standing::RolledBack { at_seq: *at_seq, reason: *reason },
            };
            prop_assert_eq!(standing(&r.output, *fill), Some(want));
        }

        // Live balances are the fills not rolled back; settled ones the
        // fills finalized.
        let mut live: BTreeMap<AccountId, (i128, i128)> = BTreeMap::new();
        let mut settled = live.clone();
        for (fill, (_, t)) in &trades {
            let (buyer, seller) = match t.taker_side {
                Side::Buy => (t.taker_account, t.maker_account),
                Side::Sell => (t.maker_account, t.taker_account),
            };
            let (q, n) = (i128::from(t.qty.0), i128::from(t.price.0) * i128::from(t.qty.0));
            let add = |m: &mut BTreeMap<AccountId, (i128, i128)>| {
                let b = m.entry(buyer).or_default();
                *b = (b.0 + q, b.1 - n);
                let s = m.entry(seller).or_default();
                *s = (s.0 - q, s.1 + n);
            };
            match decided.get(fill) {
                Some((_, Some(_))) => {}
                Some((_, None)) => {
                    add(&mut live);
                    add(&mut settled);
                }
                None => add(&mut live),
            }
        }
        let eng = r.engine.state();
        for (id, a) in &eng.accounts {
            let (lp, lq) = live.get(id).copied().unwrap_or_default();
            let (sp, sq) = settled.get(id).copied().unwrap_or_default();
            prop_assert_eq!((a.position, a.quote), (lp, lq));
            prop_assert_eq!((a.settled_position, a.settled_quote), (sp, sq));
        }
    }

    /// Commit logs, proofs and leaves from arbitrary or overwritten bytes:
    /// never panics, and whatever decodes re-encodes to the same bytes.
    #[test]
    fn commit_logs_proofs_and_leaves_are_refused_or_canonical(
        tail in prop::collection::vec(any::<u8>(), 0..700),
        prefixed in any::<bool>(),
        flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6),
        header in arb_header(),
        events in arb_events(),
    ) {
        let raw = |magic: &[u8]| {
            let mut b = if prefixed { magic.to_vec() } else { Vec::new() };
            if prefixed {
                b.push(FORMAT_VERSION);
            }
            b.extend_from_slice(&tail);
            b
        };
        let flip = |mut b: Vec<u8>| {
            for (i, v) in &flips {
                if !b.is_empty() {
                    let at = i.index(b.len());
                    b[at] = *v;
                }
            }
            b
        };
        // Valid files to mutate: a commit log and proofs from a real run.
        let bytes = encode_input_log(&header, &events);
        let mut proofs = Vec::new();
        let r = replay_with(&bytes, |s| {
            let (Some(c), eng) = (s.commit, s.engine) else {
                return;
            };
            if proofs.len() < 2 {
                proofs.extend(prove(eng, c.input_seq, LeafKey::Engine));
                if let Some(id) = eng.pending_fills().next() {
                    proofs.extend(prove(eng, c.input_seq, LeafKey::Pending(id)));
                }
            }
        }).unwrap();
        let key = test_keys::signer(0);
        let signed: Vec<_> = r.commits.iter().map(|c| sign_commit(&key, DOMAIN, *c)).collect();

        let mut logs = vec![raw(b"VMEC"), flip(encode_commit_log(&signed))];
        logs.push(flip(logs[0].clone()));
        for b in logs {
            if let Ok(c) = decode_commit_log(&b) {
                prop_assert_eq!(encode_commit_log(&c), b);
            }
        }
        let mut proof_bytes = vec![raw(b"VMEP")];
        proof_bytes.extend(proofs.iter().filter_map(encode_proof).map(flip));
        for b in proof_bytes {
            if let Ok(p) = decode_proof(&b) {
                prop_assert_eq!(encode_proof(&p), Some(b));
                // A mutated proof checks only if it still proves a leaf
                // of the real tree.
                if let Some(c) = r.commits.iter().find(|c| c.input_seq == p.input_seq) {
                    let _ = p.check(c);
                }
            }
        }
        for b in [tail.clone(), flip(tail.clone())] {
            if let Some(l) = Leaf::from_bytes(&b) {
                prop_assert_eq!(l.to_bytes(), b);
            }
        }
        // SIMULATED quote files: the same, and admission never panics on
        // what decodes.
        let vendor = test_keys::sim_vendor();
        let signers = [0, 1, 2].map(|i| test_keys::signer(i).verifying_key().to_bytes());
        let quotes: Vec<_> = signers
            .iter()
            .map(|k| sign_quote(&vendor, DOMAIN.deployment_id, *k, measure(b"build")))
            .collect();
        let valid = encode_quotes(&quotes).unwrap();
        let allow = BTreeSet::from([measure(b"build")]);
        for b in [raw(b"VMEQ"), flip(valid.clone()), flip(raw(b"VMEQ"))] {
            if let Ok(q) = decode_quotes(&b) {
                prop_assert_eq!(encode_quotes(&q), Some(b.clone()));
                let check = SimCheck { vendor: vendor.verifying_key(), allow: &allow, quotes: &b };
                let a = admit(&signers, DOMAIN.deployment_id, &check).unwrap();
                // Only an unchanged quote admits its signer.
                for (adm, key) in a.iter().zip(&signers) {
                    if adm.admitted() {
                        prop_assert!(quotes.iter().any(|g| g.signer == *key && q.contains(g)));
                    }
                }
            }
        }
    }

    /// SIMULATED allow-lists from arbitrary text: never panics, and what
    /// parses is exactly the set of its lines that are measurements.
    #[test]
    fn allow_lists_parse_only_measurement_lines(
        lines in prop::collection::vec(
            prop_oneof!["[0-9a-fA-F]{64}", "[ #0-9a-fA-Fx\t\r]{0,70}", ".{0,80}"],
            0..8,
        ),
    ) {
        let text = lines.join("\n");
        let want: Option<BTreeSet<_>> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(parse_hex32)
            .collect();
        prop_assert_eq!(parse_allow_list(&text).ok(), want);
    }

    /// A valid header followed by arbitrary record bytes: never panics, and
    /// every record that decodes obeys the invariants.
    #[test]
    fn valid_header_then_random_records(
        header in arb_header(),
        tail in prop::collection::vec(any::<u8>(), 0..2_000),
    ) {
        let mut bytes = encode_input_log(&header, &[]);
        bytes.extend_from_slice(&tail);
        let full = replay(&bytes).unwrap();
        let (_, recs) = decode_input_log(&bytes).unwrap();
        let mut eng = Engine::new(&header);
        let mut audit = Auditor::new(header.header());
        for ev in recs.map_while(Result::ok) {
            step(&mut audit, &mut eng, &ev);
        }
        prop_assert_eq!(eng.state(), full.engine.state());
    }

    /// A valid log with random bytes overwritten: never panics, and every
    /// event that still decodes obeys the invariants.
    #[test]
    fn mutated_logs_never_panic_and_stay_consistent(
        header in arb_header(),
        events in arb_events(),
        flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
    ) {
        let mut bytes = encode_input_log(&header, &events);
        for (i, b) in flips {
            let at = i.index(bytes.len());
            bytes[at] = b;
        }
        let r = replay(&bytes);
        if let Ok((mheader, recs)) = decode_input_log(&bytes) {
            let mut eng = Engine::new(&mheader);
            let mut audit = Auditor::new(mheader.header());
            for ev in recs.map_while(Result::ok) {
                step(&mut audit, &mut eng, &ev);
            }
            let full = r.unwrap();
            prop_assert_eq!(eng.state(), full.engine.state());
        }
    }

    /// Extreme values: prices, quantities, timestamps and ids near u64::MAX,
    /// with a speed bump, checkpoints and fill decisions.
    #[test]
    fn extreme_values_stay_consistent(
        bump in prop::sample::select(BUMPS.to_vec()),
        stp in 0u8..4,
        steps in prop::collection::vec(
            (
                prop_oneof![4 => 1u64..=3, 1 => Just(u64::MAX)],
                arb_side(),
                0u8..4,
                prop_oneof![Just(u64::MAX), Just(u64::MAX / 2), 1u64..=4],
                prop_oneof![Just(u64::MAX), Just(u64::MAX / 3), 1u64..=4],
                0u8..10,
                prop_oneof![3 => 0u64..60, 1 => Just(u64::MAX)],
            ),
            0..60,
        ),
    ) {
        let (header, events) = extreme_log(bump, stp, 40, steps);
        audit_all(&header, &events);
    }
}

/// account, side, kind, price, qty, `what` (0-5 order, 6 cancel, 7
/// checkpoint, 8 fill decision, 9 order near u64::MAX), id for 6 and 8.
type ExtremeStep = (u64, Side, u8, u64, u64, u8, u64);

/// The log `extreme_values_stay_consistent` builds from its steps.
fn extreme_log(
    bump: u64,
    stp: u8,
    step_ns: u64,
    steps: Vec<ExtremeStep>,
) -> (ValidHeader, Vec<InputEvent>) {
    let cfg = Config {
        max_price: Price(u64::MAX),
        max_qty: Qty(u64::MAX),
        speed_bump_ns: bump,
        self_trade: SelfTradePolicy::from_code(stp).unwrap(),
        max_open_orders: 50,
        max_pending_fills: 8,
        max_reverts: 3,
        max_open_orders_per_account: 50,
        max_recent_orders_per_key: 100,
    };
    // Extreme account ids are registered too.
    let header = test_keys::header(cfg, DOMAIN, &[1, 2, 3, u64::MAX])
        .validate()
        .unwrap();
    let mut now = 1u64;
    let mut coid = 0u64;
    let events: Vec<_> = steps
        .into_iter()
        .map(|(a, side, k, p, q, what, id)| {
            // Jump close to the end of time once in a while.
            now = if what == 9 {
                u64::MAX - 100
            } else {
                now.saturating_add(step_ns)
            };
            coid += 1;
            let signing = Signing {
                created: 0,
                coid: Some(coid),
                expiry: 0,
                life: 1,
                corrupt: false,
            };
            let mut fresh = 0;
            let body = match what {
                0..=5 | 9 => InputBody::NewOrder(
                    NewOrder {
                        account: AccountId(a),
                        signer: Signer::Account,
                        side,
                        kind: OrderKind::from_code(k).unwrap(),
                        price: Price(p),
                        qty: Qty(q),
                        creation_ts: Ts(0),
                        client_order_id: 0,
                        expiry_ts: Ts(0),
                    },
                    Sig([0; 64]),
                ),
                6 => InputBody::Cancel(
                    CancelOrder {
                        account: AccountId(a),
                        target_client_order_id: id,
                        creation_ts: Ts(0),
                        client_order_id: 0,
                    },
                    Sig([0; 64]),
                ),
                7 => InputBody::Checkpoint,
                _ => match id % 4 {
                    0 => InputBody::Finalize {
                        fill: FillId(id / 4),
                    },
                    1 => InputBody::Rollback {
                        fill: FillId(id / 4),
                        at_fault: Fault::Maker,
                    },
                    _ => InputBody::Rollback {
                        fill: FillId(id / 4),
                        at_fault: Fault::Taker,
                    },
                },
            };
            InputEvent {
                ts: Ts(now),
                body: sign(now, signing, &mut fresh, body),
            }
        })
        .collect();
    (header, events)
}

/// A case a soak found: an input whose own effect unblocks the stale
/// sweep leaves the next stale fill to the next input.
#[test]
fn a_stale_fill_unblocked_by_the_input_waits_for_the_next_sweep() {
    let steps = vec![
        (2, Side::Sell, 3, u64::MAX, u64::MAX / 3, 0, 0),
        (2, Side::Buy, 0, u64::MAX / 2, u64::MAX, 0, 0),
        (1, Side::Buy, 2, u64::MAX, u64::MAX, 0, 0),
        (2, Side::Sell, 3, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 2, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Sell, 0, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 6, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 6, 0),
        (1, Side::Buy, 1, u64::MAX / 2, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 6, 0),
        (1, Side::Sell, 0, u64::MAX / 2, u64::MAX, 0, 0),
        (2, Side::Buy, 3, u64::MAX / 2, u64::MAX / 3, 0, 0),
        (1, Side::Buy, 1, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (2, Side::Buy, 0, u64::MAX, u64::MAX / 3, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 0, 0),
        (2, Side::Sell, 3, u64::MAX / 2, u64::MAX, 0, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 9, 0),
        (1, Side::Buy, 0, u64::MAX, u64::MAX, 8, 4),
    ];
    let (header, mut events) = extreme_log(500, 0, 40, steps);
    let last = events.last().unwrap().ts;
    events.push(InputEvent {
        ts: last,
        body: InputBody::Tick,
    });
    audit_all(&header, &events);
    // The finalize reverts nothing stale; the Tick after it does.
    let out = outputs(&header, &events);
    let n = out.len();
    assert!(matches!(events[n - 2].body, InputBody::Finalize { .. }));
    assert_eq!(stale_reverts(&out[n - 2]), 0);
    assert!(stale_reverts(&out[n - 1]) > 0);
}

/// Each input's output events, from a fresh engine.
fn outputs(header: &ValidHeader, events: &[InputEvent]) -> Vec<Vec<OutputEvent>> {
    let mut eng = Engine::new(header);
    events
        .iter()
        .map(|ev| {
            let mut out = Vec::new();
            eng.apply(ev, &mut out);
            out.into_iter().map(|r| r.event).collect()
        })
        .collect()
}

fn stale_reverts(out: &[OutputEvent]) -> usize {
    out.iter()
        .filter(|e| {
            matches!(
                e,
                OutputEvent::FillRolledBack {
                    reason: RevertReason::Stale,
                    ..
                }
            )
        })
        .count()
}

/// The same, second case: an order released at the input's own time trades,
/// which lets a held-back stale fill's revert fit, then rests its remainder.
#[test]
fn a_stale_fill_unblocked_by_a_release_is_swept_after_the_releases() {
    let (header, events) = release_case();
    audit_all(&header, &events);
    // The last input releases the buy at its own time: it trades, rests,
    // and only then are the stale fills reverted.
    let out = outputs(&header, &events);
    let last = out.last().unwrap();
    let pos = |f: fn(&OutputEvent) -> bool| last.iter().position(f).unwrap();
    let released = pos(|e| matches!(e, OutputEvent::Released { .. }));
    let rested = pos(|e| matches!(e, OutputEvent::Rested { .. }));
    let revert = pos(|e| {
        matches!(
            e,
            OutputEvent::FillRolledBack {
                fill: FillId(0),
                reason: RevertReason::Stale
            }
        )
    });
    assert!(released < rested && rested < revert);
    assert_eq!(events.last().unwrap().ts, Ts(u64::MAX - 40));
}

/// The log of `a_stale_fill_unblocked_by_a_release_is_swept_after_the_releases`.
fn release_case() -> (ValidHeader, Vec<InputEvent>) {
    let (p62, p63) = (1u64 << 62, 1u64 << 63);
    let ckpt = (1, Side::Buy, 0, 1, 1, 7, 0);
    let steps = vec![
        // Fill 0: account 1 buys, notional 2^124.
        (2, Side::Sell, 3, p62, p62, 0, 0),
        (1, Side::Buy, 0, p62, p62, 0, 0),
        ckpt,
        ckpt,
        // Fills 1 and 2: account 1 sells twice, notional 2^126 each, so
        // undoing fill 0 would take its cash one past i128::MAX.
        (3, Side::Buy, 3, p63, p63, 0, 0),
        (1, Side::Sell, 0, p63, p63, 0, 0),
        ckpt,
        ckpt,
        (u64::MAX, Side::Buy, 3, p63, p63, 0, 0),
        (1, Side::Sell, 0, p63, p63, 0, 0),
        ckpt,
        ckpt,
        // Near the end of time every fill is stale and fill 0 holds back
        // the sweep. A delayed buy of 2 lots meets a 1-lot ask.
        (2, Side::Sell, 3, 1, 1, 9, 0),
        (1, Side::Buy, 0, 1, 2, 0, 0),
        ckpt,
        ckpt,
    ];
    extreme_log(40, 0, 20, steps)
}

/// A missed stale revert is refused before the input's own effect.
#[test]
fn the_auditor_refuses_a_missed_stale_revert() {
    let (header, events) = release_case();
    let mut eng = Engine::new(&header);
    let mut audit = Auditor::new(header.header());
    let last = events.len() - 1;
    for (i, ev) in events.iter().enumerate() {
        let seq = eng.next_input_seq();
        let mut out = Vec::new();
        eng.apply(ev, &mut out);
        if i < last {
            audit.observe(seq, ev, &out).unwrap();
            continue;
        }
        out.retain(|r| {
            !matches!(
                r.event,
                OutputEvent::FillRolledBack {
                    reason: RevertReason::Stale,
                    ..
                }
            )
        });
        let v = audit.observe(seq, ev, &out).unwrap_err();
        assert!(v.message.starts_with("stale fill not reverted"), "{v:?}");
    }
}

/// A path too narrow for the generator, through the auditor: restored lots
/// whose client order id a new order of the account has taken.
#[test]
fn the_auditor_follows_restored_lots_under_a_taken_id() {
    const MIN: u64 = 60_000_000_000;
    let cfg = Config {
        max_price: Price(1_000),
        max_qty: Qty(10),
        speed_bump_ns: 0,
        self_trade: SelfTradePolicy::default(),
        max_open_orders: 100,
        max_pending_fills: 100,
        max_reverts: 3,
        max_open_orders_per_account: 100,
        max_recent_orders_per_key: 1_000,
    };
    let header = test_keys::header(cfg, DOMAIN, &[1, 2, 3])
        .validate()
        .unwrap();
    let mut fresh = 0;
    let mut order = |ts: u64, coid: u64, account: u64, side: Side, price: u64, qty: u64| {
        let valid = Signing {
            created: 0,
            coid: Some(coid),
            expiry: 0,
            life: 1,
            corrupt: false,
        };
        let o = unsigned_order(account, Signer::Account, side, OrderKind::Limit, price, qty);
        InputEvent {
            ts: Ts(ts),
            body: sign(ts, valid, &mut fresh, o),
        }
    };
    let maker_fault = |ts: u64, fill: u64| InputEvent {
        ts: Ts(ts),
        body: InputBody::Rollback {
            fill: FillId(fill),
            at_fault: Fault::Maker,
        },
    };
    let events = vec![
        order(1, 1, 1, Side::Sell, 100, 2),
        order(2, 500, 3, Side::Buy, 100, 2),
        order(3, 2, 2, Side::Sell, 100, 2),
        maker_fault(4 * MIN, 0),
        // Its id has left the window: a new order takes it.
        order(6 * MIN, 500, 3, Side::Buy, 90, 1),
        maker_fault(7 * MIN, 1),
    ];
    let cov = audit_all(&header, &events);
    assert_eq!((cov.maker_faults, cov.rematched, cov.id_taken), (2, 2, 1));
}

/// The generator reaches the interesting paths, with low floors on each
/// count. Fixed seed.
#[test]
fn generator_reaches_every_path() {
    let rng = TestRng::deterministic_rng(RngAlgorithm::XorShift);
    let mut runner = TestRunner::new_with_rng(proptest::test_runner::Config::default(), rng);
    let strat = (arb_header(), arb_events());
    let mut total = Coverage::default();
    for _ in 0..1200 {
        let (header, events) = strat.new_tree(&mut runner).unwrap().current();
        total.add(&audit_all(&header, &events));
    }
    std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/../../out")).unwrap();
    std::fs::write(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../out/randomized-coverage.txt"
        ),
        format!("{total:#?}\n"),
    )
    .unwrap();
    let floors = [
        ("trades", total.trades, 500),
        ("multi_level_sweeps", total.multi_level_sweeps, 10),
        ("rested", total.rested, 500),
        ("delayed", total.delayed, 200),
        ("released", total.released, 200),
        (
            "released_at_exact_due_time",
            total.released_at_exact_due_time,
            5,
        ),
        ("finalized", total.finalized, 20),
        ("maker_faults", total.maker_faults, 20),
        ("taker_faults", total.taker_faults, 20),
        ("taker_fault_siblings", total.taker_fault_siblings, 5),
        ("stale_reverts", total.stale_reverts, 5),
        ("rematched", total.rematched, 10),
        ("too_many_reverts", total.too_many_reverts, 1),
        ("taker_ended", total.taker_ended, 1),
        ("pending_full", total.pending_full, 5),
        ("fill_not_pending", total.fill_not_pending, 20),
        ("checkpoints", total.checkpoints, 100),
        ("rejected", total.rejected, 500),
        (
            "self_trade_taker_cancels",
            total.self_trade_taker_cancels,
            20,
        ),
        (
            "self_trade_maker_cancels_then_fill",
            total.self_trade_maker_cancels_then_fill,
            1,
        ),
        ("reduce_only_fills", total.reduce_only_fills, 20),
        ("reduce_only_cancels", total.reduce_only_cancels, 20),
        ("book_full", total.book_full, 10),
        ("too_many_open_orders", total.too_many_open_orders, 5),
        ("account_full", total.account_full, 5),
        ("too_many_account_orders", total.too_many_account_orders, 5),
        ("reduce_only_pending", total.reduce_only_pending, 5),
        (
            "reduce_only_own_maker_cancels",
            total.reduce_only_own_maker_cancels,
            5,
        ),
        ("post_only_would_cross", total.post_only_would_cross, 20),
        ("post_only_rested", total.post_only_rested, 20),
        ("equal_timestamps", total.equal_timestamps, 100),
        ("unknown_account", total.unknown_account, 20),
        (
            "liquidator_not_reduce_only",
            total.liquidator_not_reduce_only,
            20,
        ),
        ("bad_expiry", total.bad_expiry, 20),
        ("expired_rejects", total.expired_rejects, 5),
        ("outside_window", total.outside_window, 20),
        ("bad_signature", total.bad_signature, 20),
        ("replayed", total.replayed, 20),
        ("too_many_recent", total.too_many_recent, 10),
        ("expired_makers", total.expired_makers, 5),
        ("expired_at_release", total.expired_at_release, 5),
        ("liquidations_accepted", total.liquidations_accepted, 20),
        ("ids_pruned", total.ids_pruned, 20),
        (
            "liquidation_cancel_refused",
            total.liquidation_cancel_refused,
            3,
        ),
        ("cancels_accepted", total.cancels_accepted, 50),
        (
            "duplicate_client_order_id",
            total.duplicate_client_order_id,
            1,
        ),
        (
            "post_only_past_expired_maker",
            total.post_only_past_expired_maker,
            1,
        ),
        ("post_only_own_cancels", total.post_only_own_cancels, 5),
        ("ioc_past_account_cap", total.ioc_past_account_cap, 5),
        ("ioc_cap_refusals", total.ioc_cap_refusals, 5),
        (
            "quota_watermark_refusals",
            total.quota_watermark_refusals,
            1,
        ),
        ("final_refusal_resent", total.final_refusal_resent, 20),
    ];
    let low: Vec<_> = floors.iter().filter(|(_, n, min)| n < min).collect();
    assert!(
        low.is_empty(),
        "generator under-reaches: {low:?}\nall: {total:?}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
            "tests/proptest-regressions/randomized.txt",
        ))),
        ..ProptestConfig::default()
    })]

    /// The verifier accepts honest logs signed by two or three signers and
    /// refuses fewer; a corrupted second log never panics it.
    #[test]
    fn the_verifier_accepts_honest_logs_and_only_them(
        header in arb_header(),
        events in arb_events(),
        mask in 0u8..8,
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    ) {
        let bytes = encode_input_log(&header, &events);
        let r = replay(&bytes).unwrap();
        let signed: Vec<Vec<_>> = (0..3)
            .map(|i| {
                let key = test_keys::signer(i);
                r.commits.iter().map(|c| sign_commit(&key, DOMAIN, *c)).collect()
            })
            .collect();
        let logs: Vec<Vec<u8>> = signed.iter().map(|s| encode_commit_log(s)).collect();
        let output = encode_output_log(&r.output);
        let opts = Options {
            signers: Some([0, 1, 2].map(|i| test_keys::signer(i).verifying_key().to_bytes())),
            output: Some(&output),
            sim: None,
        };
        let run = |given: &[&[u8]]| {
            let given: Vec<CommitLog<'_>> =
                given.iter().map(|b| CommitLog { name: "c", bytes: b }).collect();
            verify(&bytes, &given, opts).unwrap()
        };
        // A log without a checkpoint is signed by nothing.
        if r.commits.is_empty() {
            prop_assert_eq!(&run(&[&logs[0]]).failures, &[Failure::Unsigned]);
            return Ok(());
        }
        let chosen: Vec<&[u8]> = (0..3)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| logs[i].as_slice())
            .collect();
        let report = run(&chosen);
        prop_assert_eq!(report.passed(), chosen.len() >= 2, "{:?}", report.failures);
        // Mask 3 chose exactly signers 0 and 1: reuse that run.
        let honest = if mask == 3 { report } else { run(&[&logs[0], &logs[1]]) };
        prop_assert!(honest.passed(), "{:?}", honest.failures);
        prop_assert_eq!(honest.commits.len(), r.commits.len());
        let last = r.commits.last().map_or(0, |c| c.input_seq + 1);
        let tail = u64::try_from(events.len()).unwrap() - last;
        prop_assert_eq!(honest.tail, tail);

        let mut mutated = logs[1].clone();
        for (i, b) in &edits {
            let at = i.index(mutated.len());
            mutated[at] = *b;
        }
        let report = run(&[&logs[0], &mutated]);
        let same = decode_commit_log(&mutated).is_ok_and(|c| c == signed[1]);
        prop_assert_eq!(report.passed(), same, "{:?}", report.failures);
    }


    /// An input log with random bytes overwritten never panics the verifier,
    /// and passes only if its replay makes the signed commits and output.
    #[test]
    fn a_tampered_input_log_passes_only_if_it_changes_nothing_signed(
        header in arb_header(),
        events in arb_events(),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    ) {
        let bytes = encode_input_log(&header, &events);
        let r = replay(&bytes).unwrap();
        let sign = |i: u64| {
            let key = test_keys::signer(i);
            let s: Vec<_> = r.commits.iter().map(|c| sign_commit(&key, DOMAIN, *c)).collect();
            encode_commit_log(&s)
        };
        let (log0, log1) = (sign(0), sign(1));
        let output = encode_output_log(&r.output);
        let opts = Options {
            signers: Some([0, 1, 2].map(|i| test_keys::signer(i).verifying_key().to_bytes())),
            output: Some(&output),
            sim: None,
        };
        let mut mutated = bytes.clone();
        for (i, b) in &edits {
            let at = i.index(mutated.len());
            mutated[at] = *b;
        }
        let logs = [CommitLog { name: "a", bytes: &log0 }, CommitLog { name: "b", bytes: &log1 }];
        let Ok(report) = verify(&mutated, &logs, opts) else {
            // A bad header: nothing to replay, and the binary fails it.
            return Ok(());
        };
        if report.passed() {
            prop_assert_eq!(&report.commits, &r.commits);
            let again = replay(&mutated).unwrap();
            prop_assert_eq!(encode_output_log(&again.output), output);
        }
    }
}
