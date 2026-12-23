//! The checks `vme-verify` runs: replay from scratch with the auditor on
//! every event, then check every signed commit against the replay.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read;

use ed25519_dalek::{Signature, VerifyingKey};
use vme_engine::codec::{decode_commit_log, decode_input_log, encode_output_log};
use vme_engine::commit::genesis;
use vme_engine::leaf;
use vme_engine::merkle::{self, Hash};
use vme_engine::{
    replay_with, Commit, DecodeError, Domain, FillId, Leaf, LeafKey, OutputEvent, OutputRecord,
    RevertReason, SignedCommit, Step, ROOT_SIGNERS,
};

use crate::audit::{Auditor, Coverage, Violation};
use crate::sim::{admit, Admission, SimCheck};

/// How many distinct root signers must sign a commit, set independently of
/// the engine's constant.
pub const THRESHOLD: usize = 2;
const _: () = assert!(2 * THRESHOLD > ROOT_SIGNERS);

/// Largest input log the verifier reads: 1 GiB.
pub const MAX_INPUT_BYTES: u64 = 1 << 30;
/// Largest commit log or output log the verifier reads: 256 MiB, about
/// 1.7 million commits.
pub const MAX_OTHER_BYTES: u64 = 1 << 28;

/// Reads at most `cap` bytes from `r`; more is an `InvalidData` error.
pub fn read_capped(r: impl Read, cap: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    r.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than the {cap}-byte limit"),
        ));
    }
    Ok(buf)
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The tag of the signed root message.
const ROOT_TAG: &[u8; 12] = b"VME/v3/root\0";

/// Length of the signed root message.
pub const ROOT_MESSAGE_LEN: usize = 116;
// Tag, deployment, market, input, checkpoint, leaf count, root, chain head.
const _: () = assert!(ROOT_TAG.len() + 5 * 8 + 2 * 32 == ROOT_MESSAGE_LEN);

/// The bytes every root signer signs for `c`, encoded independently of the
/// engine's encoder.
#[must_use]
pub fn root_message(domain: Domain, c: &Commit) -> [u8; ROOT_MESSAGE_LEN] {
    let mut m = [0u8; ROOT_MESSAGE_LEN];
    let parts: [&[u8]; 8] = [
        ROOT_TAG,
        &domain.deployment_id.to_le_bytes(),
        &domain.market_id.to_le_bytes(),
        &c.input_seq.to_le_bytes(),
        &c.checkpoint.to_le_bytes(),
        &c.leaf_count.to_le_bytes(),
        &c.root,
        &c.chain_head,
    ];
    let mut rest = m.as_mut_slice();
    for p in parts {
        let (head, tail) = rest.split_at_mut(p.len().min(rest.len()));
        head.copy_from_slice(p.get(..head.len()).unwrap_or_default());
        rest = tail;
    }
    m
}

/// Does `s` carry a valid strict Ed25519 signature by `key`?
#[must_use]
pub fn signed_by(key: &VerifyingKey, domain: Domain, s: &SignedCommit) -> bool {
    key.verify_strict(
        &root_message(domain, &s.commit),
        &Signature::from_bytes(&s.sig.0),
    )
    .is_ok()
}

/// A commit log as given to the verifier: a name for messages, and bytes.
#[derive(Clone, Copy, Debug)]
pub struct CommitLog<'a> {
    /// Where it came from, for messages (a file name).
    pub name: &'a str,
    /// Its bytes.
    pub bytes: &'a [u8],
}

/// What to check besides the input log and the commit logs.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    /// The expected root signer keys; the header's must equal them, in
    /// order.
    pub signers: Option<[[u8; 32]; ROOT_SIGNERS]>,
    /// The operator's published output log, to compare byte for byte.
    pub output: Option<&'a [u8]>,
    /// **SIMULATION**: count only signers whose simulated quote names an
    /// allowed measurement.
    pub sim: Option<SimCheck<'a>>,
}

/// One failed check. Commit logs are named by their index in the list
/// given to [`verify`]; signers by their index in the header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The input log has a malformed record or trailing bytes.
    Malformed(DecodeError),
    /// The header's signer keys are not the ones given.
    SignerKeys {
        /// The keys in the header.
        header: [[u8; 32]; ROOT_SIGNERS],
    },
    /// Replay makes no commit, so nothing in these logs is signed.
    Unsigned,
    /// The simulated quote file does not decode.
    Quotes(DecodeError),
    /// The auditor found a broken rule, or the engine's state differs
    /// from its model at a commit; it stops auditing there.
    Audit(Violation),
    /// A commit's tree is not well formed: leaf keys out of order, or a
    /// wrong root or leaf count.
    Tree {
        /// The input the commit follows.
        input_seq: u64,
    },
    /// A commit log does not decode. Always a note: anyone can hand the
    /// verifier a junk file.
    CommitLog {
        /// Which log.
        log: usize,
        /// Why.
        error: DecodeError,
    },
    /// A signature in a commit log verifies with none of the signer keys.
    /// Always a note: only a valid signature is evidence.
    BadSignature {
        /// Which log.
        log: usize,
        /// The commit's input.
        input_seq: u64,
    },
    /// Fewer than [`THRESHOLD`] distinct counted signers signed the commit
    /// replay makes at this input.
    Uncertified {
        /// The input.
        input_seq: u64,
        /// Every signer that signed exactly this commit.
        signed: BTreeSet<usize>,
        /// Those that count: all of them, or with the simulated
        /// allow-list, the admitted ones.
        counted: BTreeSet<usize>,
    },
    /// A validly signed commit names an input after which replay makes
    /// no commit.
    Unexpected {
        /// Which log.
        log: usize,
        /// Which signer.
        signer: usize,
        /// The input it names.
        input_seq: u64,
    },
    /// A validly signed commit names an input past the end of the input
    /// log: the log given is shorter than the history the signer signed.
    AfterEnd {
        /// Which log.
        log: usize,
        /// Which signer.
        signer: usize,
        /// The input it names.
        input_seq: u64,
    },
    /// A validly signed commit differs from the one replay makes.
    Different {
        /// Which log.
        log: usize,
        /// Which signer.
        signer: usize,
        /// The input.
        input_seq: u64,
    },
    /// One signer signed two different commits for the same input.
    Equivocation {
        /// Which signer.
        signer: usize,
        /// Each log and its commit, the first one seen first.
        pair: Box<[(usize, SignedCommit); 2]>,
    },
    /// The output log given differs from the replay's.
    Output {
        /// The first byte that differs (or the shorter length).
        at: u64,
    },
}

/// Where the fills stand at the end of the log, from the replay's own
/// output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FillStanding {
    /// Fills made.
    pub fills: u64,
    /// Fills finalized.
    pub finalized: u64,
    /// Fills rolled back, by reason.
    pub rolled_back: RolledBack,
    /// Fills neither finalized nor rolled back, in id order.
    pub pending: Vec<FillId>,
    /// Decisions (finalize or rollback) after the last commit: under no
    /// signed root yet.
    pub uncommitted: u64,
}

/// Rolled-back fills, by reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RolledBack {
    /// Maker at fault.
    pub maker_at_fault: u64,
    /// Taker at fault.
    pub taker_at_fault: u64,
    /// Pending too long.
    pub stale: u64,
}

impl RolledBack {
    /// All of them.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.maker_at_fault
            .saturating_add(self.taker_at_fault)
            .saturating_add(self.stale)
    }
}

/// Everything the verifier found.
#[derive(Clone, Debug)]
pub struct Report {
    /// The root signer keys in the header.
    pub signer_keys: [[u8; 32]; ROOT_SIGNERS],
    /// Whether they were compared with ones given (`--signers`).
    pub pinned: bool,
    /// **SIMULATION**: which signers count, when an allow-list was given.
    pub admission: Option<[Admission; ROOT_SIGNERS]>,
    /// The header's domain.
    pub domain: Domain,
    /// The first link of the chain: a hash of the header bytes, which a
    /// participant can compare out of band.
    pub genesis: Hash,
    /// Well-formed inputs replayed.
    pub inputs: u64,
    /// The commits replay makes, in order.
    pub commits: Vec<Commit>,
    /// Inputs after the last commit: under no signed root.
    pub tail: u64,
    /// The chain head after the last input.
    pub chain_head: Hash,
    /// Validly signed commits checked, per log and signer.
    pub checked: Vec<[u64; ROOT_SIGNERS]>,
    /// For each commit replay makes, by input: the signers that signed
    /// exactly that commit, counted or not.
    pub signed_by: BTreeMap<u64, BTreeSet<usize>>,
    /// Fill standing at the end of the log.
    pub standing: FillStanding,
    /// What the auditor saw.
    pub coverage: Coverage,
    /// Every failed check; empty means the logs verify.
    pub failures: Vec<Failure>,
    /// Commit-log problems that do not show a signer misbehaved, such as a
    /// bad signature or a file that does not decode.
    pub notes: Vec<Failure>,
}

impl Report {
    /// Did every check pass?
    #[must_use]
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// A commit's fields on one line.
fn commit_fields(c: &Commit) -> String {
    format!(
        "checkpoint {} leaves {} root {} chain head {}",
        c.checkpoint,
        c.leaf_count,
        hex(&c.root),
        hex(&c.chain_head)
    )
}

impl Failure {
    /// A one-line description; `names` are the commit logs' names, in the
    /// order given to [`verify`].
    #[must_use]
    pub fn describe(&self, names: &[&str]) -> String {
        let name = |log: &usize| names.get(*log).copied().unwrap_or("?");
        let set = |s: &BTreeSet<usize>| {
            let v: Vec<String> = s.iter().map(ToString::to_string).collect();
            format!("{{{}}}", v.join(", "))
        };
        match self {
            Failure::Malformed(e) => format!(
                "the input log is malformed at byte {} ({:?}); a verified log has no bad records or trailing bytes",
                e.offset, e.kind
            ),
            Failure::SignerKeys { header } => format!(
                "the header names root signer keys {}, not the ones given",
                header.map(|k| hex(&k)).join(", ")
            ),
            Failure::Unsigned => {
                "replay makes no commit: nothing in these logs is signed by the root signers".into()
            }
            Failure::Quotes(e) => format!(
                "the SIMULATED quote file does not decode: {:?} at byte {}",
                e.kind, e.offset
            ),
            Failure::Audit(v) => format!("the auditor rejects the engine's output at {v}"),
            Failure::Tree { input_seq } => format!(
                "the tree after input {input_seq} is not well formed (key order, leaf count or root)"
            ),
            Failure::CommitLog { log, error } => format!(
                "{} does not decode: {:?} at byte {}",
                name(log),
                error.kind,
                error.offset
            ),
            Failure::BadSignature { log, input_seq } => format!(
                "{}: the commit after input {input_seq} is not signed by any root signer key",
                name(log)
            ),
            Failure::Uncertified {
                input_seq,
                signed,
                counted,
            } => format!(
                "the commit replay makes after input {input_seq} is signed by signers {}, of which {} count; {THRESHOLD} of {ROOT_SIGNERS} are needed",
                set(signed),
                set(counted)
            ),
            Failure::Unexpected {
                log,
                signer,
                input_seq,
            } => format!(
                "{}: signer {signer} signed a commit after input {input_seq}, where replay makes none: it signed a history other than this input log",
                name(log)
            ),
            Failure::AfterEnd {
                log,
                signer,
                input_seq,
            } => format!(
                "{}: signer {signer} signed a commit after input {input_seq}, past the end of the input log: the log given is shorter than the history it signed",
                name(log)
            ),
            Failure::Different {
                log,
                signer,
                input_seq,
            } => format!(
                "{}: signer {signer}'s commit after input {input_seq} differs from the replay's: it signed a history other than this input log",
                name(log)
            ),
            Failure::Equivocation { signer, pair } => {
                let [(a, sa), (b, sb)] = &**pair;
                format!(
                    "EQUIVOCATION: signer {signer} signed two different commits after input {}: {}: {} (signature {}); {}: {} (signature {})",
                    sa.commit.input_seq,
                    name(a),
                    commit_fields(&sa.commit),
                    hex(&sa.sig.0),
                    name(b),
                    commit_fields(&sb.commit),
                    hex(&sb.sig.0)
                )
            }
            Failure::Output { at } => {
                format!("the output log differs from the replay's at byte {at}")
            }
        }
    }
}

/// Is the tree of the commit at `step` well formed, with the engine leaf
/// naming the commit's checkpoint?
fn tree_ok(step: &Step<'_>, c: &Commit) -> bool {
    let mut last: Option<LeafKey> = None;
    let mut ordered = true;
    let mut engine_ok = false;
    let hashes = leaf::entries(
        |f| step.engine.for_each_leaf(f),
        |leaf| {
            let key = leaf.key();
            ordered &= last.is_none_or(|k| k < key);
            last = Some(key);
            if let Leaf::Engine(e) = leaf {
                engine_ok = e.next_checkpoint == c.checkpoint.saturating_add(1)
                    && e.next_input_seq == c.input_seq.saturating_add(1);
            }
        },
    );
    let count = u64::try_from(hashes.len()).unwrap_or(u64::MAX);
    ordered && engine_ok && count == c.leaf_count && merkle::root_of(hashes) == c.root
}

/// The fill standing at the end, from the replay's output records.
fn standing(output: &[OutputRecord], last_commit: Option<u64>) -> FillStanding {
    let mut st = FillStanding::default();
    let mut pending = BTreeSet::new();
    for r in output {
        let decided = match r.event {
            OutputEvent::Trade(t) => {
                st.fills = st.fills.saturating_add(1);
                pending.insert(t.fill);
                false
            }
            OutputEvent::FillFinalized { fill } => {
                st.finalized = st.finalized.saturating_add(1);
                pending.remove(&fill)
            }
            OutputEvent::FillRolledBack { fill, reason } => {
                let b = &mut st.rolled_back;
                let n = match reason {
                    RevertReason::MakerAtFault => &mut b.maker_at_fault,
                    RevertReason::TakerAtFault => &mut b.taker_at_fault,
                    RevertReason::Stale => &mut b.stale,
                };
                *n = n.saturating_add(1);
                pending.remove(&fill)
            }
            _ => false,
        };
        if decided && last_commit.is_none_or(|c| r.input_seq > c) {
            st.uncommitted = st.uncommitted.saturating_add(1);
        }
    }
    st.pending = pending.into_iter().collect();
    st
}

/// Inputs whose signatures the auditor checks together.
const PRECHECK_BLOCK: usize = 4096;

/// Replays `input`, audits every event, and checks every signed commit in
/// `logs`; fails only if the input log's header is malformed.
pub fn verify(
    input: &[u8],
    logs: &[CommitLog<'_>],
    opts: Options<'_>,
) -> Result<Report, DecodeError> {
    verify_blocks(input, logs, opts, PRECHECK_BLOCK)
}

/// [`verify`], with the auditor checking `block` signatures at a time.
fn verify_blocks(
    input: &[u8],
    logs: &[CommitLog<'_>],
    opts: Options<'_>,
    block: usize,
) -> Result<Report, DecodeError> {
    let (valid, mut ahead) = decode_input_log(input)?;
    let first_link = genesis(ahead.header_bytes());
    let mut auditor = Auditor::new(valid.header());
    let mut prechecked_to = 0u64;
    let mut next = Vec::new();
    let mut failures = Vec::new();
    let mut audit_failed = false;
    let mut inputs = 0u64;
    let mut since_commit = 0u64;
    let mut last_seq = None;
    let r = replay_with(input, |step| {
        inputs = inputs.saturating_add(1);
        since_commit = since_commit.saturating_add(1);
        last_seq = Some(step.input_seq);
        // The auditor stops after its first violation; the other checks go on.
        if !audit_failed {
            if step.input_seq >= prechecked_to {
                next.clear();
                next.extend(ahead.by_ref().take(block.max(1)).map_while(Result::ok));
                auditor.precheck(step.input_seq, &next);
                prechecked_to = step
                    .input_seq
                    .saturating_add(u64::try_from(next.len()).unwrap_or(u64::MAX));
            }
            let mut checked = auditor.observe(step.input_seq, step.event, step.outputs);
            if checked.is_ok() && step.commit.is_some() {
                checked = auditor.compare(step.input_seq, step.engine);
            }
            if let Err(v) = checked {
                failures.push(Failure::Audit(v));
                audit_failed = true;
            }
        }
        if let Some(c) = step.commit {
            since_commit = 0;
            if !tree_ok(&step, c) {
                failures.push(Failure::Tree {
                    input_seq: c.input_seq,
                });
            }
        }
    })?;
    if !audit_failed {
        if let Some(seq) = last_seq {
            if let Err(v) = auditor.compare(seq, &r.engine) {
                failures.push(Failure::Audit(v));
            }
        }
    }
    let header = r.header.header();
    if let Some(OutputEvent::InputMalformed { error }) = r.output.last().map(|o| o.event) {
        failures.push(Failure::Malformed(error));
    }
    if opts.signers.is_some_and(|k| k != header.signers) {
        failures.push(Failure::SignerKeys {
            header: header.signers,
        });
    }
    if r.commits.is_empty() {
        failures.push(Failure::Unsigned);
    }
    // SIMULATION: which signers count toward the threshold.
    let admission = match opts
        .sim
        .map(|s| admit(&header.signers, header.domain.deployment_id, &s))
    {
        None => None,
        Some(Ok(a)) => Some(a),
        Some(Err(e)) => {
            failures.push(Failure::Quotes(e));
            Some([Admission::NoQuote; ROOT_SIGNERS])
        }
    };
    let counts = |i: &usize| {
        admission
            .as_ref()
            .is_none_or(|a| a.get(*i).is_some_and(Admission::admitted))
    };
    // The keys are decoded once; the header checked that they are valid.
    let keys = header.signers.map(|b| VerifyingKey::from_bytes(&b).ok());
    let replayed: BTreeMap<u64, Commit> = r.commits.iter().map(|c| (c.input_seq, *c)).collect();
    let mut agreeing: BTreeMap<u64, BTreeSet<usize>> =
        replayed.keys().map(|s| (*s, BTreeSet::new())).collect();
    let mut seen: BTreeMap<(usize, u64), (usize, SignedCommit)> = BTreeMap::new();
    let mut checked = Vec::new();
    let mut notes = Vec::new();
    for (log, l) in logs.iter().enumerate() {
        let mut n = [0u64; ROOT_SIGNERS];
        // Try the key that signed the previous commit first.
        let mut last = 0;
        let commits = match decode_commit_log(l.bytes) {
            Ok(c) => c,
            Err(error) => {
                // A junk file is a note: it shows nothing about a signer.
                notes.push(Failure::CommitLog { log, error });
                checked.push(n);
                continue;
            }
        };
        for s in commits {
            let input_seq = s.commit.input_seq;
            let by = |i: &usize| {
                keys.get(*i)
                    .and_then(Option::as_ref)
                    .is_some_and(|k| signed_by(k, header.domain, &s))
            };
            let Some(signer) = std::iter::once(last)
                .chain((0..ROOT_SIGNERS).filter(|i| *i != last))
                .find(by)
            else {
                notes.push(Failure::BadSignature { log, input_seq });
                continue;
            };
            last = signer;
            if let Some(c) = n.get_mut(signer) {
                *c = c.saturating_add(1);
            }
            match replayed.get(&input_seq) {
                None if last_seq.is_none_or(|l| input_seq > l) => {
                    failures.push(Failure::AfterEnd {
                        log,
                        signer,
                        input_seq,
                    });
                }
                None => failures.push(Failure::Unexpected {
                    log,
                    signer,
                    input_seq,
                }),
                Some(c) if *c != s.commit => failures.push(Failure::Different {
                    log,
                    signer,
                    input_seq,
                }),
                Some(_) => {
                    if let Some(who) = agreeing.get_mut(&input_seq) {
                        who.insert(signer);
                    }
                }
            }
            match seen.get(&(signer, input_seq)) {
                Some(first) if first.1.commit != s.commit => {
                    failures.push(Failure::Equivocation {
                        signer,
                        pair: Box::new([*first, (log, s)]),
                    });
                }
                Some(_) => {}
                None => {
                    seen.insert((signer, input_seq), (log, s));
                }
            }
        }
        checked.push(n);
    }
    // Every commit replay makes needs THRESHOLD distinct counted signers.
    for (input_seq, signed) in &agreeing {
        let counted: BTreeSet<usize> = signed.iter().copied().filter(counts).collect();
        if counted.len() < THRESHOLD {
            failures.push(Failure::Uncertified {
                input_seq: *input_seq,
                signed: signed.clone(),
                counted,
            });
        }
    }
    if let Some(given) = opts.output {
        let ours = encode_output_log(&r.output);
        if given != ours.as_slice() {
            let at = given
                .iter()
                .zip(&ours)
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| given.len().min(ours.len()));
            failures.push(Failure::Output {
                at: u64::try_from(at).unwrap_or(u64::MAX),
            });
        }
    }

    Ok(Report {
        signer_keys: header.signers,
        pinned: opts.signers.is_some(),
        admission,
        signed_by: agreeing,
        domain: header.domain,
        genesis: first_link,
        inputs,
        tail: since_commit,
        chain_head: r.chain_head,
        standing: standing(&r.output, r.commits.last().map(|c| c.input_seq)),
        commits: r.commits,
        checked,
        coverage: auditor.coverage(),
        failures,
        notes,
    })
}

/// Verifier unit tests: honest logs pass, and each kind of tampering gives
/// the failure that names it.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use vme_engine::auth::sign_order;
    use vme_engine::codec::{encode_commit_log, encode_input_log, encode_quotes};
    use vme_engine::commit::sign_commit;
    use vme_engine::sim::{measure, sign_quote};
    use vme_engine::{
        replay, test_keys, AccountId, Config, Fault, FillId, InputBody, InputEvent, NewOrder,
        OrderKind, Price, Qty, RejectReason, SelfTradePolicy, Side, Signer, Ts,
    };

    const DOMAIN: Domain = Domain {
        deployment_id: 7,
        market_id: 3,
    };
    const MS: u64 = 1_000_000;

    fn order(ts: u64, account: u64, side: Side, price: u64, qty: u64) -> InputEvent {
        let o = NewOrder {
            account: AccountId(account),
            signer: Signer::Account,
            side,
            kind: OrderKind::Limit,
            price: Price(price),
            qty: Qty(qty),
            creation_ts: Ts(ts),
            client_order_id: ts,
            expiry_ts: Ts(ts + 3_600_000 * MS),
        };
        let sig = sign_order(&test_keys::account(account), DOMAIN, &o);
        InputEvent {
            ts: Ts(ts),
            body: InputBody::NewOrder(o, sig),
        }
    }

    fn at(ts: u64, body: InputBody) -> InputEvent {
        InputEvent { ts: Ts(ts), body }
    }

    /// A log with trades, a finalize and a rollback, four commits, and one
    /// input after the last commit.
    fn log() -> Vec<u8> {
        log_with(10)
    }

    /// The first `n` events of [`log`].
    fn log_with(n: usize) -> Vec<u8> {
        let config = Config {
            max_price: Price(1_000),
            max_qty: Qty(1_000),
            speed_bump_ns: 0,
            self_trade: SelfTradePolicy::CancelMaker,
            max_open_orders: 100,
            max_pending_fills: 8,
            max_reverts: 3,
            max_open_orders_per_account: 50,
            max_recent_orders_per_key: 100,
        };
        let header = test_keys::header(config, DOMAIN, &[1, 2])
            .validate()
            .unwrap();
        let events = [
            order(MS, 1, Side::Sell, 100, 5),
            order(2 * MS, 2, Side::Buy, 100, 2),
            at(3 * MS, InputBody::Checkpoint),
            order(4 * MS, 2, Side::Buy, 100, 1),
            at(5 * MS, InputBody::Checkpoint),
            at(6 * MS, InputBody::Finalize { fill: FillId(0) }),
            at(7 * MS, InputBody::Checkpoint),
            at(
                8 * MS,
                InputBody::Rollback {
                    fill: FillId(1),
                    at_fault: Fault::Taker,
                },
            ),
            at(9 * MS, InputBody::Checkpoint),
            order(10 * MS, 2, Side::Buy, 100, 1),
        ];
        encode_input_log(&header, &events[..n])
    }

    /// Every commit replay makes, signed by root signer `i`.
    fn signed_as(input: &[u8], i: u64) -> Vec<SignedCommit> {
        replay(input)
            .unwrap()
            .commits
            .iter()
            .map(|c| sign_commit(&test_keys::signer(i), DOMAIN, *c))
            .collect()
    }

    /// Signers 0 and 1's logs: just enough.
    fn two(input: &[u8]) -> Vec<Vec<SignedCommit>> {
        vec![signed_as(input, 0), signed_as(input, 1)]
    }

    fn keys() -> [[u8; 32]; 3] {
        [0, 1, 2].map(|i| test_keys::signer(i).verifying_key().to_bytes())
    }

    fn run(input: &[u8], logs: &[Vec<SignedCommit>], opts: Options<'_>) -> Report {
        let bytes: Vec<Vec<u8>> = logs.iter().map(|l| encode_commit_log(l)).collect();
        let logs: Vec<CommitLog<'_>> = bytes
            .iter()
            .map(|b| CommitLog {
                name: "test",
                bytes: b,
            })
            .collect();
        verify(input, &logs, opts).unwrap()
    }

    /// Any precheck block size gives the same report.
    #[test]
    fn every_precheck_block_size_gives_the_same_report() {
        let input = log();
        let bytes: Vec<Vec<u8>> = two(&input).iter().map(|l| encode_commit_log(l)).collect();
        let logs: Vec<CommitLog<'_>> = bytes
            .iter()
            .map(|b| CommitLog {
                name: "test",
                bytes: b,
            })
            .collect();
        let opts = Options::default();
        let whole = verify(&input, &logs, opts).unwrap();
        assert!(whole.passed(), "{:?}", whole.failures);
        assert_eq!(whole.coverage.signatures_prechecked, 4);
        for block in [1, 2, 3, 100] {
            let r = verify_blocks(&input, &logs, opts, block).unwrap();
            assert_eq!(format!("{r:?}"), format!("{whole:?}"), "block {block}");
        }
    }

    fn uncertified(input_seq: u64, signed: &[usize]) -> Failure {
        let s: BTreeSet<usize> = signed.iter().copied().collect();
        Failure::Uncertified {
            input_seq,
            signed: s.clone(),
            counted: s,
        }
    }

    #[test]
    fn honest_logs_from_two_or_three_signers_pass() {
        let input = log();
        let commits = signed_as(&input, 0);
        let numbers: Vec<u64> = commits.iter().map(|s| s.commit.checkpoint).collect();
        assert_eq!(numbers, [0, 1, 2, 3]);
        let output = vme_engine::codec::encode_output_log(&replay(&input).unwrap().output);
        let opts = Options {
            signers: Some(keys()),
            output: Some(&output),
            sim: None,
        };
        let all = [0, 1, 2].map(|i| signed_as(&input, i));
        let r = run(&input, &all, opts);
        assert!(r.passed(), "{:?}", r.failures);
        assert_eq!(r.inputs, 10);
        assert_eq!(r.tail, 1, "one order after the last commit");
        assert_eq!(r.checked, [[4, 0, 0], [0, 4, 0], [0, 0, 4]]);
        assert!(r.signed_by.values().all(|s| s.len() == 3));
        assert_eq!(r.domain, DOMAIN);
        assert!(r.coverage.trades >= 2);
        // Any two signers are enough.
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let logs = pair.map(|i| all[i].clone());
            assert!(run(&input, &logs, opts).passed());
        }
        // Two copies of one signer's log count once.
        let seqs: Vec<u64> = commits.iter().map(|s| s.commit.input_seq).collect();
        let r = run(&input, &[all[1].clone(), all[1].clone()], opts);
        let want: Vec<Failure> = seqs.iter().map(|s| uncertified(*s, &[1])).collect();
        assert_eq!(r.failures, want);
    }

    #[test]
    fn a_missing_wrongly_signed_or_extra_commit_fails() {
        let input = log();
        let commits = signed_as(&input, 1);
        let seqs: Vec<u64> = commits.iter().map(|s| s.commit.input_seq).collect();

        let mut dropped = commits.clone();
        dropped.remove(1);
        let r = run(
            &input,
            &[signed_as(&input, 0), dropped.clone()],
            Options::default(),
        );
        assert_eq!(r.failures, [uncertified(seqs[1], &[0])]);
        // The third signer makes up for it.
        let r = run(
            &input,
            &[signed_as(&input, 0), dropped, signed_as(&input, 2)],
            Options::default(),
        );
        assert!(r.passed(), "{:?}", r.failures);

        // A signature by a key that is not a root signer is a note; the
        // commit then lacks a second signer.
        let mut wrong_key = commits.clone();
        wrong_key[2] = sign_commit(&test_keys::liquidator(), DOMAIN, commits[2].commit);
        let r = run(
            &input,
            &[signed_as(&input, 0), wrong_key],
            Options::default(),
        );
        assert_eq!(r.failures, [uncertified(seqs[2], &[0])]);
        assert_eq!(
            r.notes,
            [Failure::BadSignature {
                log: 1,
                input_seq: seqs[2]
            }]
        );

        // A commit after an input that is not a checkpoint, validly
        // signed and in order.
        let mut extra = commits.clone();
        let c = Commit {
            input_seq: seqs[3] + 1,
            ..commits[3].commit
        };
        extra.push(sign_commit(&test_keys::signer(1), DOMAIN, c));
        let r = run(&input, &[signed_as(&input, 0), extra], Options::default());
        assert_eq!(
            r.failures,
            [Failure::Unexpected {
                log: 1,
                signer: 1,
                input_seq: seqs[3] + 1
            }]
        );
    }

    #[test]
    fn every_signed_field_matters() {
        let input = log();
        let commits = signed_as(&input, 0);
        let s = commits[1];
        let key = test_keys::signer(0).verifying_key();
        assert!(signed_by(&key, DOMAIN, &s));
        let c = s.commit;
        let changed = [
            Commit {
                input_seq: c.input_seq + 1,
                ..c
            },
            Commit {
                checkpoint: c.checkpoint + 1,
                ..c
            },
            Commit {
                leaf_count: c.leaf_count + 1,
                ..c
            },
            Commit { root: [9; 32], ..c },
            Commit {
                chain_head: [9; 32],
                ..c
            },
        ];
        for commit in changed {
            assert!(!signed_by(&key, DOMAIN, &SignedCommit { commit, ..s }));
        }
        let other = Domain {
            market_id: 4,
            ..DOMAIN
        };
        assert!(!signed_by(&key, other, &s));
    }

    #[test]
    fn a_false_signed_commit_and_equivocation_are_reported() {
        let input = log();
        let commits = signed_as(&input, 0);
        let seq = commits[0].commit.input_seq;
        let false_commit = Commit {
            root: [1; 32],
            ..commits[0].commit
        };
        // Signer 0 signs a second history: equivocation.
        let mut forked = commits.clone();
        forked[0] = sign_commit(&test_keys::signer(0), DOMAIN, false_commit);
        let r = run(
            &input,
            &[commits.clone(), signed_as(&input, 1), forked.clone()],
            Options::default(),
        );
        assert_eq!(
            r.failures,
            [
                Failure::Different {
                    log: 2,
                    signer: 0,
                    input_seq: seq
                },
                Failure::Equivocation {
                    signer: 0,
                    pair: Box::new([(0, commits[0]), (2, forked[0])])
                }
            ]
        );
        // A third signer that signs a false commit is reported, though two
        // others certify the true one.
        let mut lying = signed_as(&input, 2);
        lying[0] = sign_commit(&test_keys::signer(2), DOMAIN, false_commit);
        let r = run(
            &input,
            &[commits.clone(), signed_as(&input, 1), lying],
            Options::default(),
        );
        assert_eq!(
            r.failures,
            [Failure::Different {
                log: 2,
                signer: 2,
                input_seq: seq
            }]
        );
        // An older copy that stops early is fine.
        let mut logs = two(&input);
        logs.push(commits[..2].to_vec());
        let r = run(&input, &logs, Options::default());
        assert!(r.passed(), "{:?}", r.failures);
    }

    #[test]
    fn bad_logs_keys_and_outputs_fail() {
        let input = log();
        let logs = two(&input);

        let mut trailing = input.clone();
        trailing.push(0);
        let r = run(&trailing, &logs, Options::default());
        assert!(matches!(r.failures.as_slice(), [Failure::Malformed(_)]));

        // A commit log that does not decode is a note; its signer's
        // signatures are then missing.
        let bytes = encode_commit_log(&logs[1]);
        let other = encode_commit_log(&logs[0]);
        let cut = [
            CommitLog {
                name: "ok",
                bytes: &other,
            },
            CommitLog {
                name: "cut",
                bytes: &bytes[..bytes.len() - 1],
            },
        ];
        let r = verify(&input, &cut, Options::default()).unwrap();
        assert!(matches!(r.notes[0], Failure::CommitLog { log: 1, .. }));
        assert_eq!(r.failures.len(), 4);
        assert!(r
            .failures
            .iter()
            .all(|f| matches!(f, Failure::Uncertified { .. })));

        let mut wrong = keys();
        wrong.swap(0, 1);
        let pin = Options {
            signers: Some(wrong),
            ..Options::default()
        };
        let r = run(&input, &logs, pin);
        assert_eq!(r.failures, [Failure::SignerKeys { header: keys() }]);

        let mut output = vme_engine::codec::encode_output_log(&replay(&input).unwrap().output);
        output[20] ^= 1;
        let opts = Options {
            output: Some(&output),
            ..Options::default()
        };
        let r = run(&input, &logs, opts);
        assert_eq!(r.failures, [Failure::Output { at: 20 }]);

        assert!(verify(&input[..10], &[], Options::default()).is_err());
    }

    /// The root message, byte for byte, from fields chosen here.
    #[test]
    fn the_root_message_is_the_spec_bytes() {
        let c = Commit {
            input_seq: 0x0102_0304_0506_0708,
            checkpoint: 0x1112_1314_1516_1718,
            leaf_count: 0x2122_2324_2526_2728,
            root: [0xaa; 32],
            chain_head: [0xbb; 32],
        };
        let d = Domain {
            deployment_id: 0x3132_3334_3536_3738,
            market_id: 0x4142_4344_4546_4748,
        };
        let mut want = b"VME/v3/root\0".to_vec();
        want.extend([0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31]);
        want.extend([0x48, 0x47, 0x46, 0x45, 0x44, 0x43, 0x42, 0x41]);
        want.extend([8, 7, 6, 5, 4, 3, 2, 1]);
        want.extend([0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
        want.extend([0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21]);
        want.extend([0xaa; 32]);
        want.extend([0xbb; 32]);
        assert_eq!(want.len(), ROOT_MESSAGE_LEN);
        assert_eq!(root_message(d, &c).as_slice(), want.as_slice());

        // And it is what the engine signs.
        let s = sign_commit(&test_keys::signer(0), d, c);
        assert!(signed_by(&test_keys::signer(0).verifying_key(), d, &s));
    }

    #[test]
    fn a_log_without_commits_is_unsigned() {
        let input = log_with(2);
        assert!(signed_as(&input, 0).is_empty());
        let r = run(&input, &[vec![]], Options::default());
        assert_eq!(r.failures, [Failure::Unsigned]);
        assert_eq!(r.tail, 2);
    }

    #[test]
    fn a_signed_commit_past_the_input_log_says_the_log_is_short() {
        let full = log();
        let commits = signed_as(&full, 0);
        let short = log_with(5);
        let r = run(&short, &two(&full), Options::default());
        let seqs: Vec<u64> = commits.iter().map(|s| s.commit.input_seq).collect();
        let after = |log, input_seq| Failure::AfterEnd {
            log,
            signer: log,
            input_seq,
        };
        assert_eq!(
            r.failures,
            [
                after(0, seqs[2]),
                after(0, seqs[3]),
                after(1, seqs[2]),
                after(1, seqs[3])
            ]
        );
    }

    /// Junk among the logs is a note: anyone can hand the verifier junk,
    /// and only a validly signed commit is evidence.
    #[test]
    fn junk_among_the_logs_is_a_note() {
        let input = log();
        let [a, b] = <[Vec<SignedCommit>; 2]>::try_from(two(&input)).unwrap();
        let mut forged = a.clone();
        forged[0] = sign_commit(&test_keys::liquidator(), DOMAIN, a[0].commit);
        let junk = [0u8; 3];
        let (a, b, bad) = (
            encode_commit_log(&a),
            encode_commit_log(&b),
            encode_commit_log(&forged),
        );
        let logs = [
            CommitLog {
                name: "a",
                bytes: &a,
            },
            CommitLog {
                name: "junk",
                bytes: &junk,
            },
            CommitLog {
                name: "forged",
                bytes: &bad,
            },
            CommitLog {
                name: "b",
                bytes: &b,
            },
        ];
        let r = verify(&input, &logs, Options::default()).unwrap();
        assert!(r.passed(), "{:?}", r.failures);
        assert!(matches!(
            r.notes.as_slice(),
            [
                Failure::CommitLog { log: 1, .. },
                Failure::BadSignature { log: 2, .. }
            ]
        ));
        assert_eq!(r.checked, [[4, 0, 0], [0; 3], [3, 0, 0], [0, 4, 0]]);
    }

    /// Ids kept alive by resent duplicates hold no quota slot, a stream
    /// keeps at most twice its quota of ids, and the auditor agrees.
    #[test]
    fn the_auditor_agrees_with_the_engine_on_the_kept_ids_cap() {
        let min = 60_000 * MS;
        let config = Config {
            max_price: Price(1_000),
            max_qty: Qty(1_000),
            speed_bump_ns: 0,
            self_trade: SelfTradePolicy::CancelMaker,
            max_open_orders: 100,
            max_pending_fills: 8,
            max_reverts: 3,
            max_open_orders_per_account: 50,
            max_recent_orders_per_key: 1,
        };
        let header = test_keys::header(config, DOMAIN, &[1, 2])
            .validate()
            .unwrap();
        let sell = |m: u64, coid: u64| {
            let o = NewOrder {
                account: AccountId(1),
                signer: Signer::Account,
                side: Side::Sell,
                kind: OrderKind::Limit,
                price: Price(500 + coid),
                qty: Qty(1),
                creation_ts: Ts(m * min),
                client_order_id: coid,
                expiry_ts: Ts(m * min + 3_600_000 * MS),
            };
            let sig = sign_order(&test_keys::account(1), DOMAIN, &o);
            at(m * min, InputBody::NewOrder(o, sig))
        };
        let events = [
            sell(0, 1),
            sell(4, 1),
            sell(6, 2),
            sell(8, 1),
            sell(10, 2),
            sell(12, 3),
            sell(14, 5),
            at(14 * min + 1, InputBody::Checkpoint),
        ];
        let input = encode_input_log(&header, &events);
        let r = replay(&input).unwrap();
        let refused: Vec<(u64, RejectReason)> = r
            .output
            .iter()
            .filter_map(|o| match o.event {
                OutputEvent::Rejected { reason } => Some((o.input_seq, reason)),
                _ => None,
            })
            .collect();
        assert_eq!(
            refused,
            [
                (1, RejectReason::Replayed),
                (3, RejectReason::Replayed),
                (4, RejectReason::Replayed),
                (5, RejectReason::TooManyRecentOrders),
            ]
        );
        let report = run(&input, &two(&input), Options::default());
        assert!(report.passed(), "{:?}", report.failures);
        assert_eq!(report.coverage.kept_ids_cap, 1);
    }

    #[test]
    fn the_threshold_is_the_engine_s() {
        assert_eq!(THRESHOLD, vme_engine::ROOT_THRESHOLD);
    }

    /// SIMULATION: only admitted signers count toward 2 of 3.
    #[test]
    fn only_admitted_signers_count_with_the_simulated_allow_list() {
        let input = log();
        let all = [0, 1, 2].map(|i| signed_as(&input, i));
        let vendor = test_keys::sim_vendor();
        let good = measure(b"good build");
        let bad = measure(b"other build");
        let [s0, s1, s2] = keys();
        let dep = DOMAIN.deployment_id;
        let quotes = [
            sign_quote(&vendor, dep, s0, good),
            sign_quote(&vendor, dep, s1, bad),
            sign_quote(&vendor, dep, s2, good),
        ];
        let qbytes = encode_quotes(&quotes).unwrap();
        let allow = BTreeSet::from([good]);
        let sim = SimCheck {
            vendor: vendor.verifying_key(),
            allow: &allow,
            quotes: &qbytes,
        };
        let opts = Options {
            sim: Some(sim),
            ..Options::default()
        };
        // Signers 0 and 2 are admitted: they certify.
        let r = run(&input, &[all[0].clone(), all[2].clone()], opts);
        assert!(r.passed(), "{:?}", r.failures);
        assert_eq!(
            r.admission,
            Some([
                Admission::Admitted(good),
                Admission::NotListed(bad),
                Admission::Admitted(good)
            ])
        );
        // Signers 0 and 1: signer 1 does not count.
        let r = run(&input, &[all[0].clone(), all[1].clone()], opts);
        assert_eq!(r.failures.len(), 4);
        assert!(r.failures.iter().all(|f| matches!(
            f,
            Failure::Uncertified { signed, counted, .. }
                if signed.len() == 2 && *counted == BTreeSet::from([0])
        )));
        // A quote file that does not decode admits nobody.
        let opts = Options {
            sim: Some(SimCheck {
                quotes: b"junk",
                ..sim
            }),
            ..Options::default()
        };
        let r = run(&input, &all, opts);
        assert!(matches!(r.failures[0], Failure::Quotes(_)));
        assert_eq!(r.failures.len(), 5);
        // Quotes made for another deployment admit nobody here.
        let elsewhere =
            encode_quotes(&quotes.map(|q| sign_quote(&vendor, dep + 1, q.signer, q.measurement)))
                .unwrap();
        let opts = Options {
            sim: Some(SimCheck {
                quotes: &elsewhere,
                ..sim
            }),
            ..Options::default()
        };
        let r = run(&input, &all, opts);
        assert_eq!(r.admission, Some([Admission::BadQuote; 3]));
        assert!(!r.passed());
    }

    /// The standing tally adds up: every fill is finalized, rolled back or
    /// pending, and decisions after the last commit are counted.
    #[test]
    fn the_standing_tells_final_from_pending_and_undone() {
        let r = run(&log(), &two(&log()), Options::default());
        let s = &r.standing;
        let undone = s.rolled_back.total();
        let pending = u64::try_from(s.pending.len()).unwrap();
        assert_eq!(s.fills, s.finalized + undone + pending);
        let one_taker = RolledBack {
            taker_at_fault: 1,
            ..RolledBack::default()
        };
        assert_eq!((s.finalized, s.rolled_back), (1, one_taker));
        assert!(!s.pending.contains(&FillId(0)) && !s.pending.contains(&FillId(1)));
        assert_eq!(s.uncommitted, 0);

        // Cut before the last checkpoint: the rollback is under no commit.
        let input = log_with(8);
        let r = run(&input, &two(&input), Options::default());
        assert_eq!(r.standing.uncommitted, 1);
        assert_eq!(r.standing.rolled_back, one_taker);

        // Before any decision both fills are pending.
        let input = log_with(5);
        let r = run(&input, &two(&input), Options::default());
        assert_eq!(r.standing.pending, [FillId(0), FillId(1)]);
        assert_eq!(r.standing.finalized, 0);
    }

    #[test]
    fn reads_are_capped() {
        let bytes = [7u8; 100];
        assert_eq!(read_capped(&bytes[..], 100).unwrap().len(), 100);
        assert!(read_capped(&bytes[..], 99).is_err());
        assert!(read_capped(&bytes[..0], 0).unwrap().is_empty());
    }
}
