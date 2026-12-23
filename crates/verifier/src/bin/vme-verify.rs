//! `vme-verify`: replay, audit and check every signed commit; `--report FILE`
//! has every detail. Exit codes: 0 all passed, 1 a check failed, 2 bad usage.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::process::ExitCode;

use ed25519_dalek::VerifyingKey;
use vme_engine::auth::parse_key;
use vme_engine::codec::parse_hex32;
use vme_engine::sim::parse_allow_list;
use vme_engine::ROOT_SIGNERS;
use vme_verifier::sim::SimCheck;
use vme_verifier::verify::{
    hex, read_capped, verify, CommitLog, FillStanding, Options, Report, RolledBack,
    MAX_INPUT_BYTES, MAX_OTHER_BYTES, THRESHOLD,
};

const USAGE: &str = "usage:
  vme-verify <input.vmei> <commits.vmec>... (--signers <hex>,<hex>,<hex> | --no-pin)
             [--output <output.vmeo>] [--report <report.txt>]
             [--sim-quotes <quotes.vmeq> --sim-allow-list <allow.txt> --sim-vendor-key <hex>]
  Give each root signer's commit log; 2 of the 3 signers must sign every commit.
  The --sim-* flags are a SIMULATION of attestation, not the real thing.";

/// Longest failure or note line in the summary; the report has them whole.
const MAX_LINE: usize = 200;
/// The most notes, and the most failures, the summary shows.
const MAX_SHOWN: usize = 10;

fn main() -> ExitCode {
    let mut out = String::new();
    let result = parse(std::env::args_os().skip(1).collect()).and_then(|a| run(&a, &mut out));
    // The exit code is the verdict, whatever happens to stdout.
    let _ = std::io::stdout().lock().write_all(out.as_bytes());
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

/// The command line, parsed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    input: String,
    /// The commit logs, one per signer or in any mix.
    commits: Vec<String>,
    output: Option<String>,
    signers: Option<[[u8; 32]; ROOT_SIGNERS]>,
    no_pin: bool,
    report: Option<String>,
    sim_quotes: Option<String>,
    sim_allow: Option<String>,
    sim_vendor: Option<VerifyingKey>,
}

/// Sets `slot` once; a flag given twice is a usage error.
fn once<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("{flag} given twice\n{USAGE}"));
    }
    Ok(())
}

fn parse(args: Vec<OsString>) -> Result<Args, String> {
    let args = args
        .into_iter()
        .map(|a| {
            a.into_string()
                .map_err(|a| format!("argument {a:?} is not UTF-8\n{USAGE}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut it = args.into_iter().peekable();
    let Some(input) = it.next() else {
        return Err(USAGE.into());
    };
    let mut a = Args {
        input,
        ..Args::default()
    };
    while let Some(path) = it.next_if(|s| !s.starts_with("--")) {
        a.commits.push(path);
    }
    if a.commits.is_empty() {
        return Err(USAGE.into());
    }
    while let Some(flag) = it.next() {
        if flag == "--no-pin" {
            if a.no_pin {
                return Err(format!("--no-pin given twice\n{USAGE}"));
            }
            a.no_pin = true;
            continue;
        }
        let value = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))?;
        match flag.as_str() {
            "--output" => once(&mut a.output, &flag, value)?,
            "--signers" => once(&mut a.signers, &flag, parse_signers(&value)?)?,
            "--report" => once(&mut a.report, &flag, value)?,
            "--sim-quotes" => once(&mut a.sim_quotes, &flag, value)?,
            "--sim-allow-list" => once(&mut a.sim_allow, &flag, value)?,
            "--sim-vendor-key" => once(&mut a.sim_vendor, &flag, parse_vendor(&value)?)?,
            _ => return Err(format!("unknown flag {flag}\n{USAGE}")),
        }
    }
    if a.no_pin && a.signers.is_some() {
        return Err(format!(
            "--signers and --no-pin cannot both be given\n{USAGE}"
        ));
    }
    let sim_given = [
        a.sim_quotes.is_some(),
        a.sim_allow.is_some(),
        a.sim_vendor.is_some(),
    ];
    if sim_given.contains(&true) && sim_given.contains(&false) {
        return Err(format!(
            "--sim-quotes, --sim-allow-list and --sim-vendor-key go together\n{USAGE}"
        ));
    }
    if let Some(report) = &a.report {
        let inputs = std::iter::once(&a.input)
            .chain(&a.commits)
            .chain(a.output.as_ref())
            .chain(a.sim_quotes.as_ref())
            .chain(a.sim_allow.as_ref());
        for p in inputs {
            if same_file(report, p) {
                return Err(format!("--report {report} would overwrite an input"));
            }
        }
    }
    Ok(a)
}

/// Do two paths name one file? Equal text, or the same canonical path.
fn same_file(a: &str, b: &str) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        )
}

/// 64 hex digits, nothing else (no sign, no spaces).
fn parse_key_hex(s: &str) -> Result<[u8; 32], String> {
    parse_hex32(s).ok_or_else(|| format!("a key is 64 hex digits, got {s:?}"))
}

/// Parses the simulated vendor key as a strict Ed25519 public key.
fn parse_vendor(s: &str) -> Result<VerifyingKey, String> {
    parse_key(&parse_key_hex(s)?)
        .ok_or_else(|| format!("--sim-vendor-key {s} is not a valid strict Ed25519 public key"))
}

/// Exactly three comma-separated keys, in header order.
fn parse_signers(s: &str) -> Result<[[u8; 32]; ROOT_SIGNERS], String> {
    let keys = s
        .split(',')
        .map(parse_key_hex)
        .collect::<Result<Vec<_>, _>>()?;
    keys.try_into()
        .map_err(|_| format!("--signers wants {ROOT_SIGNERS} comma-separated keys"))
}

/// Reads a file of at most `cap` bytes, checking its size before reading.
fn read(path: &str, cap: u64) -> Result<Vec<u8>, String> {
    let err = |e: std::io::Error| format!("read {path}: {e}");
    let f = File::open(path).map_err(err)?;
    let len = f.metadata().map_err(err)?.len();
    if len > cap {
        return Err(format!(
            "read {path}: {len} bytes, more than the {cap}-byte limit"
        ));
    }
    read_capped(f, cap).map_err(err)
}

/// Cuts `s` to at most [`MAX_LINE`] characters.
fn cut(s: &str) -> String {
    match s.char_indices().nth(MAX_LINE) {
        Some((i, _)) => format!("{}... (see --report)", s.get(..i).unwrap_or_default()),
        None => s.to_owned(),
    }
}

/// Runs the verifier, writing the summary to `out`; `Ok(passed)`, or a
/// usage or I/O error.
fn run(a: &Args, out: &mut String) -> Result<bool, String> {
    let input = read(&a.input, MAX_INPUT_BYTES)?;
    let logs_bytes = a
        .commits
        .iter()
        .map(|n| read(n, MAX_OTHER_BYTES))
        .collect::<Result<Vec<_>, _>>()?;
    let output = a
        .output
        .as_ref()
        .map(|p| read(p, MAX_OTHER_BYTES))
        .transpose()?;
    let names: Vec<&str> = a.commits.iter().map(String::as_str).collect();
    let logs: Vec<CommitLog<'_>> = names
        .iter()
        .zip(&logs_bytes)
        .map(|(name, bytes)| CommitLog { name, bytes })
        .collect();
    let quotes = a
        .sim_quotes
        .as_ref()
        .map(|p| read(p, MAX_OTHER_BYTES))
        .transpose()?;
    let allow = match &a.sim_allow {
        Some(p) => {
            let text = String::from_utf8(read(p, MAX_OTHER_BYTES)?)
                .map_err(|_| format!("{p}: not UTF-8 text"))?;
            Some(
                parse_allow_list(&text)
                    .map_err(|n| format!("{p}: line {n}: not a 64-hex-digit measurement"))?,
            )
        }
        None => None,
    };
    let sim = match (&quotes, &allow, a.sim_vendor) {
        (Some(quotes), Some(allow), Some(vendor)) => Some(SimCheck {
            vendor,
            allow,
            quotes,
        }),
        _ => None,
    };
    let opts = Options {
        signers: a.signers,
        output: output.as_deref(),
        sim,
    };
    let report = match verify(&input, &logs, opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(
                out,
                "FAIL: bad header in {}: {:?} at byte {}; nothing can be replayed",
                a.input, e.kind, e.offset
            );
            return Ok(false);
        }
    };
    let pinned_or_waived = a.signers.is_some() || a.no_pin;
    summary(out, &report, a, &names, pinned_or_waived);
    if let Some(path) = &a.report {
        // The verdict stands even if the report cannot be written.
        if let Err(e) = write_report(path, &report, &names) {
            eprintln!("error: write {path}: {e}");
        }
    }
    Ok(report.passed() && pinned_or_waived)
}

/// Validly signed commits in one log, by signer.
fn per_signer(n: &[u64; ROOT_SIGNERS]) -> String {
    let parts: Vec<String> = n
        .iter()
        .enumerate()
        .filter(|(_, c)| **c > 0)
        .map(|(i, c)| format!("{c} by signer {i}"))
        .collect();
    if parts.is_empty() {
        "no validly signed commits".into()
    } else {
        format!("validly signed commits: {}", parts.join(", "))
    }
}

fn standing_line(s: &FillStanding) -> String {
    let RolledBack {
        maker_at_fault: maker,
        taker_at_fault: taker,
        stale,
    } = s.rolled_back;
    let mut line = format!(
        "{} fills: {} finalized; rolled back {maker} maker at fault, {taker} taker at fault, {stale} stale; {} pending (a rollback can still undo)",
        s.fills,
        s.finalized,
        s.pending.len()
    );
    if s.uncommitted > 0 {
        let _ = write!(line, "; {} decisions after the last commit", s.uncommitted);
    }
    line
}

fn summary(out: &mut String, r: &Report, a: &Args, names: &[&str], pinned_or_waived: bool) {
    let _ = writeln!(
        out,
        "root signer keys {} (deployment {}, market {}), from the header of {}; genesis {}",
        r.signer_keys.map(|k| hex(&k)).join(", "),
        r.domain.deployment_id,
        r.domain.market_id,
        a.input,
        hex(&r.genesis)
    );
    let _ = writeln!(
        out,
        "replayed {} inputs; {} commits; {} inputs after the last commit are under no signed root",
        r.inputs,
        r.commits.len(),
        r.tail
    );
    for (name, n) in names.iter().zip(&r.checked) {
        let _ = writeln!(out, "{name}: {}", per_signer(n));
    }
    if let Some(adm) = &r.admission {
        for (i, x) in adm.iter().enumerate() {
            let _ = writeln!(out, "SIMULATED measurement: signer {i} {}", x.describe());
        }
    }
    let _ = writeln!(out, "standing: {}", standing_line(&r.standing));
    // Notes are capped like failures.
    for n in r.notes.iter().take(MAX_SHOWN) {
        let _ = writeln!(
            out,
            "note: {} (not counted against any signer)",
            cut(&n.describe(names))
        );
    }
    if r.notes.len() > MAX_SHOWN {
        let _ = writeln!(
            out,
            "... {} more notes (see --report)",
            r.notes.len().saturating_sub(MAX_SHOWN)
        );
    }
    for f in r.failures.iter().take(MAX_SHOWN) {
        let _ = writeln!(out, "FAIL: {}", cut(&f.describe(names)));
    }
    if r.failures.len() > MAX_SHOWN {
        let _ = writeln!(
            out,
            "... {} more failures (see --report)",
            r.failures.len().saturating_sub(MAX_SHOWN)
        );
    }
    if !pinned_or_waived {
        let _ = writeln!(
            out,
            "FAIL: no signer keys pinned: pass --signers with the keys obtained out of band, or --no-pin to accept the header's keys unchecked"
        );
    }
    if r.passed() && pinned_or_waived {
        let pin = if a.signers.is_some() {
            "signer keys pinned".to_owned()
        } else {
            "signer keys NOT pinned (--no-pin): they are only what the header says".to_owned()
        };
        let mut not_given = Vec::new();
        if a.output.is_none() {
            not_given.push("no output log compared (--output)");
        }
        if r.admission.is_none() {
            not_given.push("no SIMULATED measurement check (--sim-*)");
        } else {
            not_given.push(
                "only signers admitted by the SIMULATED allow-list counted (a simulation, not attestation)",
            );
        }
        let _ = writeln!(
            out,
            "OK: every check passed (auditor, trees, signatures, every checkpoint in {} signed by {THRESHOLD} of {ROOT_SIGNERS} root signers); {pin}; {} unsigned inputs after the last commit; {}nothing here shows the input log is complete",
            a.input,
            r.tail,
            not_given
                .iter()
                .fold(String::new(), |s, n| format!("{s}{n}; "))
        );
    }
}

fn write_report(path: &str, r: &Report, names: &[&str]) -> std::io::Result<()> {
    let mut w = BufWriter::new(File::create(path)?);
    for (i, k) in r.signer_keys.iter().enumerate() {
        writeln!(w, "root signer {i} key {}", hex(k))?;
    }
    writeln!(w, "pinned {}", r.pinned)?;
    if let Some(adm) = &r.admission {
        for (i, x) in adm.iter().enumerate() {
            writeln!(w, "SIMULATED measurement: signer {i} {}", x.describe())?;
        }
    }
    writeln!(w, "domain {:?}", r.domain)?;
    writeln!(w, "genesis {}", hex(&r.genesis))?;
    writeln!(
        w,
        "inputs {}\ntail {}\nchain head {}",
        r.inputs,
        r.tail,
        hex(&r.chain_head)
    )?;
    for c in &r.commits {
        let who = r
            .signed_by
            .get(&c.input_seq)
            .map(|s| format!("{s:?}"))
            .unwrap_or_default();
        writeln!(
            w,
            "commit after input {}: checkpoint {} leaves {} root {} chain {} signed by {who}",
            c.input_seq,
            c.checkpoint,
            c.leaf_count,
            hex(&c.root),
            hex(&c.chain_head)
        )?;
    }
    for (name, n) in names.iter().zip(&r.checked) {
        writeln!(w, "{name}: {}", per_signer(n))?;
    }
    writeln!(w, "standing: {}", standing_line(&r.standing))?;
    writeln!(w, "coverage {:?}", r.coverage)?;
    for n in &r.notes {
        writeln!(w, "note: {}", n.describe(names))?;
    }
    for f in &r.failures {
        writeln!(w, "FAIL: {}", f.describe(names))?;
    }
    writeln!(w, "{}", if r.passed() { "PASS" } else { "FAILED" })?;
    w.flush()
}

/// Command-line parsing tests.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Result<Args, String> {
        parse(s.iter().map(OsString::from).collect())
    }

    const KEY: &str = "7e4619b9e3c81af592f07f8e5d3fa2833a362d90e6d6ecf68c182e7d41be245c";

    #[test]
    fn flags_parse_once_each() {
        let three = format!("{KEY},{KEY},{KEY}");
        let a = args(&["i", "c", "d", "e", "--signers", &three]).unwrap();
        assert_eq!(a.commits, ["c", "d", "e"]);
        assert_eq!(
            a.signers.map(|k| k.map(|k| hex(&k))),
            Some([KEY; 3].map(String::from))
        );
        assert!(!a.no_pin);
        assert!(args(&["i", "c", "--no-pin"]).unwrap().no_pin);
        let sim = args(&[
            "i",
            "c",
            "--no-pin",
            "--sim-quotes",
            "q",
            "--sim-allow-list",
            "l",
            "--sim-vendor-key",
            KEY,
        ])
        .unwrap();
        assert_eq!(sim.sim_quotes.as_deref(), Some("q"));
        let two = format!("{KEY},{KEY}");
        for bad in [
            &["i"][..],
            &["i", "--no-pin"],
            &["i", "c", "--output"],
            &["i", "c", "--bogus", "x"],
            &["i", "c", "--output", "a", "d"],
            &["i", "c", "--output", "a", "--output", "b"],
            &["i", "c", "--report", "a", "--report", "b"],
            &["i", "c", "--signers", &three, "--signers", &three],
            &["i", "c", "--signers", &two],
            &["i", "c", "--signers", KEY],
            &["i", "c", "--no-pin", "--no-pin"],
            &["i", "c", "--no-pin", "--signers", &three],
            &["i", "c", "--report", "i"],
            &["i", "c", "d", "--report", "d"],
            &["i", "c", "--output", "o", "--report", "o"],
            &["i", "c", "--sim-quotes", "q"],
            &["i", "c", "--sim-quotes", "q", "--sim-allow-list", "l"],
            &[
                "i",
                "c",
                "--sim-quotes",
                "q",
                "--sim-allow-list",
                "l",
                "--sim-vendor-key",
                KEY,
                "--report",
                "l",
            ],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_key_is_exactly_64_hex_digits() {
        assert!(parse_key_hex(KEY).is_ok());
        assert_eq!(parse_key_hex(&KEY.to_uppercase()), parse_key_hex(KEY));
        let plus = format!("+{}", KEY.get(1..).unwrap());
        let short = KEY.get(1..).unwrap().to_owned();
        let long = format!("{KEY}0");
        let space = format!(" {}", KEY.get(1..).unwrap());
        for bad in [plus, short, long, space, "g".repeat(64)] {
            assert!(parse_key_hex(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_non_utf8_argument_is_a_usage_error() {
        use std::os::unix::ffi::OsStringExt;
        let a = vec![OsString::from_vec(vec![0xff]), OsString::from("c")];
        assert!(parse(a).is_err());
    }

    #[test]
    fn long_lines_are_cut_on_a_char_boundary() {
        assert_eq!(cut("short"), "short");
        let long = "é".repeat(300);
        let c = cut(&long);
        assert!(c.starts_with(&"é".repeat(MAX_LINE)));
        assert!(c.ends_with("(see --report)"));
    }
}
