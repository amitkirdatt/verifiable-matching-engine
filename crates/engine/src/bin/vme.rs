//! `vme`: replay an input log into an output log, and make and check
//! inclusion proofs. Exit codes: 0 success, 1 a check failed, 2 bad usage.

use std::fmt::Write as _;
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::process::ExitCode;

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use vme_engine::auth::{parse_key, WINDOW_PAST_NS};
use vme_engine::codec::{
    decode_commit_log, decode_input_log, decode_proof, decode_quotes, encode_commit_log,
    encode_output_log, encode_proof, parse_hex32,
};
use vme_engine::commit::{
    certification, certified_standings, full_root, prove, sign_commit, CertifiedStanding, Commit,
    NotCertified, Standing,
};
use vme_engine::{
    replay, replay_with, sim, AccountId, Answer, FillId, Leaf, LeafKey, OrderId, OutputEvent,
    OutputRecord, SeenKey, SeenTimes, Stream, ROOT_SIGNERS, ROOT_THRESHOLD,
};

const USAGE: &str = "usage:
  vme replay <input.vmei> <output.vmeo> [--expect <output.vmeo>] [--text <listing.txt>]
             [--commits <commits.vmec> --sign <signer.seed>]
  vme prove <input.vmei> (<seq>|latest) <key> <proof.vmep>
             key: (account|order|waiting|fill) <id> | engine
                  | seen <account> (orders|liquidator|cancels) <client-order-id>
  vme check-proof <input.vmei> <proof.vmep> <commits.vmec>...
             (--signers <hex>,<hex>,<hex> | --no-pin)
             [--sim-quotes <quotes.vmeq> --sim-allow-list <allow.txt> --sim-vendor-key <hex>]
  vme sim-measure <file>        (SIMULATION: prints a simulated measurement)";

/// Why a command stopped.
enum Fail {
    /// Bad arguments or unreadable input: exit 2.
    Usage(String),
    /// A check failed: exit 1.
    Check(String),
}

impl From<String> for Fail {
    fn from(s: String) -> Self {
        Fail::Usage(s)
    }
}

impl From<&str> for Fail {
    fn from(s: &str) -> Self {
        Fail::Usage(s.into())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    let result = match args.first().map(String::as_str) {
        Some("replay") => run_replay(rest),
        Some("prove") => run_prove(rest),
        Some("check-proof") => run_check_proof(rest),
        Some("sim-measure") => run_sim_measure(rest),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Check(msg)) => {
            eprintln!("{msg}");
            ExitCode::from(1)
        }
        Err(Fail::Usage(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

/// The largest input or output log read: 1 GiB.
const MAX_LOG_BYTES: u64 = 1 << 30;
/// The largest other file read: 256 MiB, as `vme-verify`.
const MAX_OTHER_BYTES: u64 = 1 << 28;

/// Reads at most `cap` bytes; a larger file is refused.
fn read_capped(path: &str, cap: u64) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {path}: {e}"))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > cap {
        return Err(format!("read {path}: larger than the {cap}-byte limit"));
    }
    Ok(buf)
}

fn read_log(path: &str) -> Result<Vec<u8>, String> {
    read_capped(path, MAX_LOG_BYTES)
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    read_capped(path, MAX_OTHER_BYTES)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn parse_u64(s: &str) -> Result<u64, String> {
    s.parse()
        .map_err(|_| format!("not a number: {s:?}\n{USAGE}"))
}

/// 64 hex digits, nothing else (no sign, no spaces).
fn parse_key_hex(s: &str) -> Result<[u8; 32], String> {
    parse_hex32(s).ok_or_else(|| format!("a key is 64 hex digits, got {s:?}"))
}

/// Three comma-separated keys, as `--signers` takes them.
fn parse_signers(s: &str) -> Result<[[u8; 32]; ROOT_SIGNERS], String> {
    let keys = s
        .split(',')
        .map(parse_key_hex)
        .collect::<Result<Vec<_>, _>>()?;
    keys.try_into()
        .map_err(|_| format!("--signers wants {ROOT_SIGNERS} comma-separated keys"))
}

/// Prints a SIMULATED measurement of a file (a tagged hash), for an
/// allow-list. Not attestation.
fn run_sim_measure(args: &[String]) -> Result<(), Fail> {
    let [path] = args else {
        return Err(USAGE.into());
    };
    println!(
        "{}  SIMULATED measurement of {path} (not attestation)",
        hex(&sim::measure(&read(path)?))
    );
    Ok(())
}

/// Reads a root signer's 32-byte Ed25519 seed. Owned buffers are wiped on
/// drop, but copies may remain (best effort).
fn read_seed(path: &str) -> Result<SigningKey, String> {
    let bytes = Zeroizing::new(read(path)?);
    if bytes.len() != 32 {
        return Err(format!("{path}: a seed file holds exactly 32 bytes"));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

fn run_replay(args: &[String]) -> Result<(), Fail> {
    let mut it = args.iter();
    let input = it.next().ok_or(USAGE)?;
    let output = it.next().ok_or(USAGE)?;
    let (mut expect, mut text, mut commits, mut sign) = (None, None, None, None);
    while let Some(flag) = it.next() {
        let slot = match flag.as_str() {
            "--expect" => &mut expect,
            "--text" => &mut text,
            "--commits" => &mut commits,
            "--sign" => &mut sign,
            other => return Err(format!("unknown flag {other:?}\n{USAGE}").into()),
        };
        *slot = Some(it.next().ok_or(USAGE)?);
    }
    if commits.is_some() != sign.is_some() {
        return Err(format!("--commits and --sign go together\n{USAGE}").into());
    }
    let key = sign.map(|s| read_seed(s)).transpose()?;

    let bytes = read_log(input)?;
    let result = replay(&bytes).map_err(|e| format!("{input}: bad header: {e:?}"))?;
    let encoded = encode_output_log(&result.output);
    fs::write(output, &encoded).map_err(|e| format!("write {output}: {e}"))?;

    if let Some(path) = text {
        // Streamed to the file.
        let file = fs::File::create(path).map_err(|e| format!("create {path}: {e}"))?;
        let mut w = BufWriter::new(file);
        for r in &result.output {
            writeln!(w, "{} {} {:?}", r.input_seq, r.ts.0, r.event)
                .map_err(|e| format!("write {path}: {e}"))?;
        }
        w.flush().map_err(|e| format!("write {path}: {e}"))?;
    }

    let count = |f: fn(&OutputEvent) -> bool| result.output.iter().filter(|r| f(&r.event)).count();
    println!(
        "input events: {}  output records: {}  trades: {}  rejected: {}  cancelled: {}",
        result.engine.next_input_seq(),
        result.output.len(),
        count(|e| matches!(e, OutputEvent::Trade(_))),
        count(|e| matches!(e, OutputEvent::Rejected { .. })),
        count(|e| matches!(e, OutputEvent::Cancelled { .. })),
    );
    println!(
        "pending fills: {}  resting orders: {}  output bytes: {}",
        result.engine.pending_fills().count(),
        result.engine.state().book.orders().count(),
        encoded.len(),
    );
    let seqs: Vec<String> = result
        .commits
        .iter()
        .map(|c| c.input_seq.to_string())
        .collect();
    println!(
        "commits after inputs: [{}]  chain head: {}",
        seqs.join(", "),
        hex(&result.chain_head),
    );
    let malformed = match result.output.last().map(|r| r.event) {
        Some(OutputEvent::InputMalformed { error }) => {
            println!("input malformed at byte {}: {:?}", error.offset, error.kind);
            true
        }
        _ => false,
    };

    // Compare before signing: never sign an output that did not match.
    if let Some(path) = expect {
        let want = read_log(path)?;
        if want == encoded {
            println!("MATCH: output equals {path}");
        } else {
            let at = want
                .iter()
                .zip(&encoded)
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| want.len().min(encoded.len()));
            return Err(Fail::Check(format!(
                "MISMATCH with {path}: first difference at byte {at}; nothing signed"
            )));
        }
    }

    if let (Some(path), Some(key)) = (commits, key) {
        if malformed {
            return Err("the input log ends in a malformed record; nothing signed".into());
        }
        let header = result.header.header();
        let mine = key.verifying_key().to_bytes();
        let Some(index) = header.signers.iter().position(|k| *k == mine) else {
            return Err("the seed is not for any of the header's three signer keys".into());
        };
        println!("signing as root signer {index}, after replaying the log myself");
        let signed: Vec<_> = result
            .commits
            .iter()
            .map(|c| sign_commit(&key, header.domain, *c))
            .collect();
        fs::write(path, encode_commit_log(&signed)).map_err(|e| format!("write {path}: {e}"))?;
        println!("wrote {} signed commits to {path}", signed.len());
    }
    Ok(())
}

/// The leaf key named by `prove`'s key words.
fn parse_leaf_key(words: &[String]) -> Result<LeafKey, Fail> {
    let word = |i: usize| words.get(i).map_or("", String::as_str);
    let key = match (word(0), words.len()) {
        ("engine", 1) => LeafKey::Engine,
        ("account", 2) => LeafKey::Account(AccountId(parse_u64(word(1))?)),
        ("order", 2) => LeafKey::Resting(OrderId(parse_u64(word(1))?)),
        ("waiting", 2) => LeafKey::Waiting(OrderId(parse_u64(word(1))?)),
        ("fill", 2) => LeafKey::Pending(FillId(parse_u64(word(1))?)),
        ("seen", 4) => LeafKey::Seen(SeenKey {
            account: AccountId(parse_u64(word(1))?),
            stream: match word(2) {
                "orders" => Stream::AccountOrders,
                "liquidator" => Stream::LiquidatorOrders,
                "cancels" => Stream::Cancels,
                other => return Err(format!("unknown stream {other:?}\n{USAGE}").into()),
            },
            client_order_id: parse_u64(word(3))?,
        }),
        (w @ ("engine" | "account" | "order" | "waiting" | "fill" | "seen"), _) => {
            let n = if w == "engine" {
                "no arguments"
            } else if w == "seen" {
                "3 arguments"
            } else {
                "1 argument"
            };
            return Err(format!("{w:?} takes {n}\n{USAGE}").into());
        }
        (other, _) => return Err(format!("unknown leaf key {other:?}\n{USAGE}").into()),
    };
    Ok(key)
}

fn run_prove(args: &[String]) -> Result<(), Fail> {
    let [input, at, words @ .., out] = args else {
        return Err(USAGE.into());
    };
    let key = parse_leaf_key(words)?;
    let want = match at.as_str() {
        "latest" => None,
        s => Some(parse_u64(s)?),
    };
    let bytes = read_log(input)?;
    // Keep the proof for the wanted commit, or for each in turn if latest.
    let mut found = None;
    replay_with(&bytes, |s| {
        let (Some(c), engine) = (s.commit, s.engine) else {
            return;
        };
        if want.is_none_or(|w| w == c.input_seq) {
            found = Some((*c, prove(engine, c.input_seq, key)));
        }
    })
    .map_err(|e| format!("{input}: bad header: {e:?}"))?;
    let Some((commit, proof)) = found else {
        let what = want.map_or_else(
            || "no commit".into(),
            |w| format!("no commit after input {w}"),
        );
        return Err(format!("{what} in {input}").into());
    };
    let Some(proof) = proof else {
        return Err(Fail::Check(format!(
            "could not prove the {} at the commit after input {}",
            describe_key(&key),
            commit.input_seq
        )));
    };
    let bytes = encode_proof(&proof).ok_or("the proof is too long to encode")?;
    fs::write(out, bytes).map_err(|e| format!("write {out}: {e}"))?;
    match proof.check(&commit) {
        Some(Answer::Present(leaf)) => println!("leaf: {}", describe(leaf)),
        Some(Answer::Absent) => println!("absent: no {}", describe_key(&proof.proof.key)),
        None => {
            let what = describe_key(&key);
            return Err(Fail::Check(format!(
                "the proof for the {what} does not check out"
            )));
        }
    }
    println!(
        "commit after input {} (checkpoint {}), root {}",
        commit.input_seq,
        commit.checkpoint,
        hex(&commit.root)
    );
    println!("wrote proof to {out}");
    Ok(())
}

/// `check-proof`'s arguments.
struct CheckArgs<'a> {
    input: &'a str,
    proof: &'a str,
    commits: Vec<&'a str>,
    /// `Some` with `--signers`, `None` with `--no-pin`.
    pin: Option<[[u8; 32]; ROOT_SIGNERS]>,
    /// SIMULATION: quote file, allow-list file and vendor key, together.
    sim: Option<(&'a str, &'a str, ed25519_dalek::VerifyingKey)>,
}

/// Parses `check-proof`'s arguments: signer keys pinned with `--signers` or
/// `--no-pin`, and the three `--sim-*` flags together.
fn parse_check_args(args: &[String]) -> Result<CheckArgs<'_>, Fail> {
    let mut positional = Vec::new();
    let (mut pin, mut no_pin) = (None, false);
    let (mut quotes, mut allow, mut vendor) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .map(String::as_str)
                .ok_or_else(|| Fail::Usage(format!("{a} needs a value\n{USAGE}")))
        };
        let twice = || Fail::Usage(format!("{a} given twice\n{USAGE}"));
        match a.as_str() {
            "--signers" => {
                let keys = parse_signers(value()?)?;
                if pin.replace(keys).is_some() {
                    return Err(twice());
                }
            }
            "--no-pin" => {
                if std::mem::replace(&mut no_pin, true) {
                    return Err(twice());
                }
            }
            "--sim-quotes" => {
                if quotes.replace(value()?).is_some() {
                    return Err(twice());
                }
            }
            "--sim-allow-list" => {
                if allow.replace(value()?).is_some() {
                    return Err(twice());
                }
            }
            "--sim-vendor-key" => {
                let v = value()?;
                let key = parse_key(&parse_key_hex(v)?).ok_or_else(|| {
                    Fail::Usage(format!(
                        "--sim-vendor-key {v} is not a valid strict Ed25519 public key"
                    ))
                })?;
                if vendor.replace(key).is_some() {
                    return Err(twice());
                }
            }
            s if s.starts_with("--") => return Err(USAGE.into()),
            s => positional.push(s),
        }
    }
    if pin.is_some() == no_pin {
        return Err(Fail::Usage(format!(
            "give --signers with the root signer keys you trust, or --no-pin to use the header's\n{USAGE}"
        )));
    }
    let sim = match (quotes, allow, vendor) {
        (Some(q), Some(l), Some(v)) => Some((q, l, v)),
        (None, None, None) => None,
        _ => {
            return Err(Fail::Usage(format!(
                "--sim-quotes, --sim-allow-list and --sim-vendor-key go together\n{USAGE}"
            )))
        }
    };
    let [input, proof, commits @ ..] = positional.as_slice() else {
        return Err(USAGE.into());
    };
    if commits.is_empty() {
        return Err(USAGE.into());
    }
    Ok(CheckArgs {
        input,
        proof,
        commits: commits.to_vec(),
        pin,
        sim,
    })
}

/// One line about why a commit is not certified.
fn not_certified(paths: &[&str], c: &Commit, why: &NotCertified) -> String {
    match why {
        NotCertified::NoCommit => format!("replay gives no commit after input {}", c.input_seq),
        NotCertified::Different { log, signer } => format!(
            "{} holds a commit after input {} signed by root signer {signer} that differs from the one replay gives",
            paths.get(*log).copied().unwrap_or("?"),
            c.input_seq
        ),
        NotCertified::TooFew { signed, counted } => format!(
            "the commit after input {} (checkpoint {}) that replay gives is signed by root signers {signed:?}, of which {counted:?} count; {ROOT_THRESHOLD} of {ROOT_SIGNERS} are needed",
            c.input_seq, c.checkpoint
        ),
    }
}

fn run_check_proof(args: &[String]) -> Result<(), Fail> {
    let a = parse_check_args(args)?;
    let input = a.input;
    let input_bytes = read_log(input)?;
    let (header, _) =
        decode_input_log(&input_bytes).map_err(|e| format!("{input}: bad header: {e:?}"))?;
    let h = header.header();
    println!(
        "root signer keys {} (deployment {}, market {}), from the header of {input}",
        h.signers.map(|k| hex(&k)).join(", "),
        h.domain.deployment_id,
        h.domain.market_id
    );
    let pinned = match a.pin {
        Some(pin) if pin != h.signers => {
            return Err(Fail::Check(format!(
                "FAIL: {input}'s header names other signer keys than the ones given"
            )));
        }
        Some(_) => "pinned with --signers",
        None => "NOT pinned (--no-pin): they come from the header, which the operator wrote",
    };
    println!("signer keys {pinned}");
    // SIMULATION: which signers count toward the threshold.
    let mut counts = [true; ROOT_SIGNERS];
    if let Some((qpath, lpath, vendor)) = a.sim {
        let quotes = decode_quotes(&read(qpath)?).map_err(|e| {
            Fail::Check(format!(
                "FAIL: {qpath} is not a SIMULATED quote file ({:?} at byte {})",
                e.kind, e.offset
            ))
        })?;
        let text = String::from_utf8(read(lpath)?)
            .map_err(|_| format!("{lpath}: the allow-list is not UTF-8"))?;
        let allow = sim::parse_allow_list(&text)
            .map_err(|n| format!("{lpath}: line {n} is not a 64-hex-digit measurement"))?;
        counts = sim::admitted(&h.signers, h.domain.deployment_id, &vendor, &allow, &quotes);
        for (i, ok) in counts.iter().enumerate() {
            println!(
                "SIMULATED: root signer {i} {} (a simulation, not attestation)",
                if *ok { "admitted" } else { "not admitted" }
            );
        }
    }
    // A file that does not decode is skipped with a note.
    let (mut paths, mut logs) = (Vec::new(), Vec::new());
    for path in &a.commits {
        match decode_commit_log(&read(path)?) {
            Ok(l) => {
                paths.push(*path);
                logs.push(l);
            }
            Err(e) => println!(
                "note: {path} is not a commit log ({:?} at byte {}); skipped",
                e.kind, e.offset
            ),
        }
    }
    let p = decode_proof(&read(a.proof)?).map_err(|e| format!("{}: {e:?}", a.proof))?;
    // Replay the log: the commit is the one this log gives. Keep what is
    // needed about the state at it, and its root rebuilt from every leaf.
    let mut at = None;
    let r = replay_with(&input_bytes, |s| {
        if s.commit.is_some_and(|c| c.input_seq == p.input_seq) {
            at = Some(AtCommit::of(s.engine));
        }
    })
    .map_err(|e| format!("{input}: bad header: {e:?}"))?;
    let commit_at = |seq: u64| {
        r.commits
            .iter()
            .find(|x| x.input_seq == seq)
            .ok_or_else(|| {
                Fail::Check(format!(
                    "FAIL: replaying {input} gives no commit after input {seq}"
                ))
            })
    };
    let c = commit_at(p.input_seq)?;
    let signers = certification(&header, &logs, &counts, c)
        .map_err(|why| Fail::Check(format!("FAIL: {}", not_certified(&paths, c, &why))))?;
    let at = at.ok_or_else(|| Fail::Check(format!("FAIL: no state at input {}", c.input_seq)))?;
    if at.rebuilt != (c.root, c.leaf_count) {
        return Err(Fail::Check(format!(
            "FAIL: the root of the commit after input {} is not the one rebuilt from every leaf of the replayed state",
            c.input_seq
        )));
    }
    let pending: Vec<FillId> = at.pending.iter().map(|(f, _)| *f).collect();
    let answer = p.check(c).ok_or_else(|| {
        Fail::Check(format!(
            "FAIL: the proof does not lead to the signed root of the commit after input {}",
            c.input_seq
        ))
    })?;
    let later = r
        .commits
        .iter()
        .filter(|x| x.input_seq > c.input_seq)
        .count();
    println!(
        "commit after input {} (checkpoint {}): a replay of {input} gives it, and root signers {:?} certified it ({ROOT_THRESHOLD} of {ROOT_SIGNERS} needed)",
        c.input_seq, c.checkpoint, signers
    );
    match answer {
        Answer::Present(leaf) => {
            println!("    {}", describe(leaf));
            if let Leaf::Seen(_, t) = leaf {
                println!("    {}", seen_present_note(*t));
            }
        }
        Answer::Absent => {
            println!("    no {}", describe_key(&p.proof.key));
            if let Some(note) = absence_note(&p.proof.key, &at, &r.output) {
                println!("    {note}");
            }
        }
    }
    println!("    {later} later commits in the log");
    if let Answer::Present(Leaf::Pending(f, _)) = answer {
        let own = certified_standings(&header, &r.output, &r.commits, &logs, &counts, &[*f]);
        if let Some(Some(s)) = own.first() {
            println!("    fill {} since: {}", f.0, describe_standing(s));
        }
    }
    // What became of the fills pending at the commit, counting only
    // decisions a certified commit covers.
    let (mut fin, mut back, mut open, mut later_commit, mut uncertified) = (0u64, 0, 0, 0, 0);
    let all = certified_standings(&header, &r.output, &r.commits, &logs, &counts, &pending);
    for s in all.into_iter().flatten() {
        let n = match s {
            CertifiedStanding::Decided {
                standing: Standing::Final { .. },
                ..
            } => &mut fin,
            CertifiedStanding::Decided { .. } => &mut back,
            CertifiedStanding::Pending => &mut open,
            CertifiedStanding::NotCommitted(_) => &mut later_commit,
            CertifiedStanding::Uncertified(_) => &mut uncertified,
        };
        *n = n.saturating_add(1);
    }
    println!(
        "    {} fills pending at this commit: {fin} finalized and {back} rolled back since (certified), {later_commit} decided after the last commit, {open} still pending",
        pending.len()
    );
    if uncertified > 0 {
        return Err(Fail::Check(format!(
            "FAIL: {uncertified} of these fills were decided, but no commit since is certified"
        )));
    }
    let keys = if a.pin.is_some() {
        "pinned keys"
    } else {
        "keys NOT pinned"
    };
    match answer {
        Answer::Present(Leaf::Account(..)) => println!(
            "OK: settled balances are final; live balances include the pending fills ({keys})"
        ),
        Answer::Present(_) => println!("OK: the leaf is in the certified commit ({keys})"),
        Answer::Absent => println!("OK: no such leaf is in the certified commit ({keys})"),
    }
    Ok(())
}

/// What `check-proof` keeps about the state at the proof's commit.
struct AtCommit {
    /// The root and leaf count rebuilt from every leaf.
    rebuilt: ([u8; 32], u64),
    /// Each pending fill and its taker order.
    pending: Vec<(FillId, OrderId)>,
    next_fill: u64,
    next_input_seq: u64,
    /// Each stream's watermark: inputs created at or before it are refused.
    watermarks: Vec<((AccountId, Stream), u64)>,
}

impl AtCommit {
    fn of(engine: &vme_engine::Engine) -> AtCommit {
        AtCommit {
            rebuilt: full_root(engine),
            pending: engine
                .state()
                .pending
                .iter()
                .map(|(f, p)| (*f, p.taker_order))
                .collect(),
            next_fill: engine.next_fill(),
            next_input_seq: engine.next_input_seq(),
            watermarks: engine.seen().watermarks().map(|(s, w)| (s, w.0)).collect(),
        }
    }
}

/// What an absent key means at the commit, where it is not obvious.
fn absence_note(key: &LeafKey, at: &AtCommit, output: &[OutputRecord]) -> Option<String> {
    match *key {
        LeafKey::Pending(f) if f.0 < at.next_fill => Some(format!(
            "fill {} was made before this commit, and finalized or rolled back by it",
            f.0
        )),
        LeafKey::Pending(f) => Some(format!("fill {} had not been made by this commit", f.0)),
        LeafKey::Resting(id) | LeafKey::Waiting(id) => {
            if id.0 >= at.next_input_seq {
                return Some(format!("input {} comes after this commit", id.0));
            }
            let accepted = output.iter().any(|r| {
                r.input_seq == id.0 && matches!(r.event, OutputEvent::Accepted { order } if order == id)
            });
            if !accepted {
                return Some(format!("input {} was not an accepted order", id.0));
            }
            let n = at.pending.iter().filter(|(_, t)| *t == id).count();
            Some(if n > 0 {
                format!(
                    "order {} has {n} pending fills as taker: a rollback with the maker at fault can put lots back on the book under this id",
                    id.0
                )
            } else {
                format!(
                    "order {} was accepted; this shows only that it is not {} at this commit",
                    id.0,
                    if matches!(key, LeafKey::Resting(_)) { "resting" } else { "waiting" }
                )
            })
        }
        LeafKey::Account(a) => Some(format!(
            "an account has a leaf from its first accepted order: no order of account {} was accepted by this commit, or it is not registered",
            a.0
        )),
        LeafKey::Seen(k) => Some(seen_absence_note(k, at)),
        _ => None,
    }
}

/// The replay window in whole minutes, for notes.
const WINDOW_MINUTES: u64 = WINDOW_PAST_NS / 60_000_000_000;

/// What a present seen-set entry means at the commit.
fn seen_present_note(t: SeenTimes) -> String {
    format!(
        "an input with this id passed its signature and window checks and was recorded, which does not mean it was accepted. As of this commit, a new input with this id arriving at or before {} (input time, ns) is refused, as a replay if it passes the earlier checks; one arriving later is not refused as a replay unless an input after this commit recorded the id again. The entry counts toward the stream's quota through {}",
        t.kept_from.0.saturating_add(WINDOW_PAST_NS),
        t.quota_from.0.saturating_add(WINDOW_PAST_NS)
    )
}

/// What an absent seen-set entry means at the commit.
fn seen_absence_note(k: SeenKey, at: &AtCommit) -> String {
    let live = if k.stream == Stream::AccountOrders {
        ", or because the account still has a live (resting or waiting) order with this id: see `order` and `waiting`"
    } else {
        ""
    };
    let note = format!(
        "no input with client order id {} is remembered for this stream: none was recorded, or the last one left the {WINDOW_MINUTES}-minute window ({WINDOW_MINUTES} minutes after the later of its creation and arrival time, or a refused duplicate's creation). One arriving right after this commit (see the later commits) would not be refused as a replay; it could still be refused for other reasons, such as its signature, window, expiry or quota{live}",
        k.client_order_id
    );
    match at
        .watermarks
        .iter()
        .find(|(s, _)| *s == (k.account, k.stream))
    {
        Some((_, w)) => {
            format!("{note}, and this stream refuses any input created at or before {w}")
        }
        None => note,
    }
}

/// What became of one fill, for people.
fn describe_standing(s: &CertifiedStanding) -> String {
    match s {
        CertifiedStanding::Decided {
            standing: Standing::Final { at_seq },
            ..
        } => format!("finalized at input {at_seq} (certified)"),
        CertifiedStanding::Decided {
            standing: Standing::RolledBack { at_seq, reason },
            ..
        } => format!("rolled back at input {at_seq}, {reason:?} (certified)"),
        CertifiedStanding::Decided { .. } | CertifiedStanding::Pending => "still pending".into(),
        CertifiedStanding::NotCommitted(_) => "decided after the last commit".into(),
        CertifiedStanding::Uncertified(_) => "decided, but no commit since is certified".into(),
    }
}

/// A stream's key word in `prove`.
fn stream_word(s: Stream) -> &'static str {
    match s {
        Stream::AccountOrders => "orders",
        Stream::LiquidatorOrders => "liquidator",
        Stream::Cancels => "cancels",
    }
}

/// What a key names, for people.
fn describe_key(key: &LeafKey) -> String {
    match key {
        LeafKey::Engine => "engine leaf".into(),
        LeafKey::Account(id) => format!("account {}", id.0),
        LeafKey::Resting(id) => format!("resting order {}", id.0),
        LeafKey::Waiting(id) => format!("waiting order {}", id.0),
        LeafKey::Pending(f) => format!("pending fill {}", f.0),
        LeafKey::Reverts(id) => format!("revert count for order {}", id.0),
        LeafKey::Ended(id) => format!("ended taker order {}", id.0),
        LeafKey::Seen(k) => format!(
            "seen entry: account {} {} client order id {}",
            k.account.0,
            stream_word(k.stream),
            k.client_order_id
        ),
        LeafKey::Watermark(a, s) => format!("watermark: account {} {}", a.0, stream_word(*s)),
    }
}

/// One line about a leaf, for people.
fn describe(leaf: &Leaf) -> String {
    match leaf {
        Leaf::Engine(e) => format!(
            "engine: next input {} next checkpoint {} last ts {}",
            e.next_input_seq, e.next_checkpoint, e.last_ts.0
        ),
        Leaf::Account(id, a) => format!(
            "account {}: live position {} lots, quote {}; settled position {} lots, quote {}",
            id.0, a.position, a.quote, a.settled_position, a.settled_quote
        ),
        Leaf::Resting(id, o) => format!(
            "resting order {}: account {} {:?} {} @ {} (priority number {})",
            id.0, o.account.0, o.side, o.remaining.0, o.price.0, o.priority
        ),
        Leaf::Waiting(id, d) => format!(
            "waiting order {}: account {} {:?} {:?} {} @ {} until {}",
            id.0,
            d.order.account.0,
            d.order.side,
            d.order.kind,
            d.order.qty.0,
            d.order.price.0,
            d.release_ts.0
        ),
        Leaf::Pending(f, p) => format!(
            "pending fill {}: order {} {:?} {} @ {} against order {}, matched at {}",
            f.0, p.taker_order.0, p.taker.side, p.qty.0, p.price.0, p.maker_order.0, p.matched_ts.0
        ),
        Leaf::Reverts(id, n) => format!("revert count: order {} {n}", id.0),
        Leaf::Ended(id) => format!("ended taker: order {}", id.0),
        Leaf::Seen(k, t) => format!(
            "seen: account {} {} client order id {} counted from {} kept from {}",
            k.account.0,
            stream_word(k.stream),
            k.client_order_id,
            t.quota_from.0,
            t.kept_from.0
        ),
        Leaf::Watermark(a, s, t) => {
            format!("watermark: account {} {} at {}", a.0, stream_word(*s), t.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn every_key_form_parses_and_bad_ones_are_refused() {
        let seen = |account, stream, client_order_id| {
            LeafKey::Seen(SeenKey {
                account: AccountId(account),
                stream,
                client_order_id,
            })
        };
        for (s, want) in [
            ("engine", LeafKey::Engine),
            ("account 4", LeafKey::Account(AccountId(4))),
            ("order 7", LeafKey::Resting(OrderId(7))),
            ("waiting 7", LeafKey::Waiting(OrderId(7))),
            ("fill 2", LeafKey::Pending(FillId(2))),
            ("seen 2 orders 9", seen(2, Stream::AccountOrders, 9)),
            ("seen 2 liquidator 9", seen(2, Stream::LiquidatorOrders, 9)),
            ("seen 2 cancels 9", seen(2, Stream::Cancels, 9)),
        ] {
            assert!(
                matches!(parse_leaf_key(&words(s)), Ok(k) if k == want),
                "{s}"
            );
        }
        for s in [
            "",
            "engine 1",
            "account",
            "fill x",
            "seen 2 orders",
            "seen 2 bogus 9",
            "ended 3",
        ] {
            assert!(
                matches!(parse_leaf_key(&words(s)), Err(Fail::Usage(_))),
                "{s:?}"
            );
        }
    }

    #[test]
    fn a_seen_absence_note_names_the_watermark_only_if_the_stream_has_one() {
        let at = AtCommit {
            rebuilt: ([0; 32], 0),
            pending: Vec::new(),
            next_fill: 0,
            next_input_seq: 0,
            watermarks: vec![
                ((AccountId(2), Stream::Cancels), 77),
                ((AccountId(3), Stream::AccountOrders), 88),
            ],
        };
        let key = |stream| SeenKey {
            account: AccountId(2),
            stream,
            client_order_id: 5,
        };
        let marked = seen_absence_note(key(Stream::Cancels), &at);
        assert!(marked.contains("client order id 5") && marked.contains("at or before 77"));
        let plain = seen_absence_note(key(Stream::AccountOrders), &at);
        assert!(plain.contains("client order id 5") && !plain.contains("at or before"));
    }

    #[test]
    fn a_seen_absence_note_names_live_orders_only_for_the_orders_stream() {
        let at = AtCommit {
            rebuilt: ([0; 32], 0),
            pending: Vec::new(),
            next_fill: 0,
            next_input_seq: 0,
            watermarks: Vec::new(),
        };
        for (stream, live) in [
            (Stream::AccountOrders, true),
            (Stream::LiquidatorOrders, false),
            (Stream::Cancels, false),
        ] {
            let k = SeenKey {
                account: AccountId(2),
                stream,
                client_order_id: 5,
            };
            assert_eq!(
                seen_absence_note(k, &at).contains("live"),
                live,
                "{stream:?}"
            );
        }
    }

    #[test]
    fn a_seen_present_note_gives_both_deadlines_one_window_after_their_times() {
        let t = SeenTimes {
            quota_from: vme_engine::Ts(1_000),
            kept_from: vme_engine::Ts(2_000),
        };
        let note = seen_present_note(t);
        let kept = format!("at or before {} ", 2_000 + WINDOW_PAST_NS);
        let quota = format!("quota through {}", 1_000 + WINDOW_PAST_NS);
        assert!(note.contains(&kept) && note.contains(&quota), "{note}");
        assert!(note.contains("not mean it was accepted"));
    }

    #[test]
    fn a_known_key_word_with_the_wrong_count_names_its_count() {
        for (s, want) in [
            ("account", "\"account\" takes 1 argument"),
            ("engine 1", "\"engine\" takes no arguments"),
            ("seen 2 orders", "\"seen\" takes 3 arguments"),
            ("", "unknown leaf key \"\""),
        ] {
            assert!(
                matches!(parse_leaf_key(&words(s)), Err(Fail::Usage(m)) if m.starts_with(want)),
                "{s:?}"
            );
        }
    }
}
