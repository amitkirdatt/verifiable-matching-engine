//! `vme-bench run DIR [--quick] [--meta TEXT]...` writes the results files
//! into DIR; `vme-bench report DIR` prints the report. Exit codes 0, 1, 2.

use std::fs;
use std::io::Write as _;
use std::process::ExitCode;

use vme_bench::measure::{
    apply_latency, clock_overhead, commit_cost, signature_latency, split_latency, throughput,
    ORDERS_PER_ROUND,
};
use vme_bench::results::{report, Table, FILES};
use vme_bench::stats::{median, per_second, summary, COLUMNS};
use vme_bench::workload::{market, SEED};

const USAGE: &str = "usage:
  vme-bench run <dir> [--quick] [--meta <text>]...
  vme-bench report <dir>";

/// Sizes for one run.
struct Plan {
    inputs: u64,
    books: &'static [u64],
    rounds: u64,
    runs: u64,
}

const FULL: Plan = Plan {
    inputs: 100_000,
    books: &[100, 1_000, 10_000, 60_000],
    rounds: 30,
    runs: 3,
};

const QUICK: Plan = Plan {
    inputs: 2_000,
    books: &[100, 1_000],
    rounds: 5,
    runs: 1,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((cmd, rest)) if cmd == "run" => run(rest),
        Some((cmd, [dir])) if cmd == "report" => print_report(dir),
        _ => Err((2, USAGE.to_owned())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

type Fail = (u8, String);

fn usage(msg: &str) -> Fail {
    (2, format!("{msg}\n{USAGE}"))
}

fn measured(msg: String) -> Fail {
    (1, msg)
}

/// The percentile cells of a latency row: `n/a` where too few samples
/// support a percentile.
fn cells(samples: &mut [u64]) -> Result<Vec<String>, Fail> {
    let s = summary(samples).ok_or_else(|| measured("no samples".into()))?;
    Ok(s.iter()
        .map(|v| v.map_or_else(|| "n/a".to_owned(), |v| v.to_string()))
        .collect())
}

/// Writes one results file, refusing to follow a symlink in its place.
fn write(dir: &str, name: &str, t: &Table) -> Result<(), Fail> {
    let path = format!("{dir}/{name}");
    if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err((2, format!("refusing to write through the symlink {path}")));
    }
    fs::write(&path, t.to_csv()).map_err(|e| (2, format!("write {path}: {e}")))
}

fn table(meta: &[String], cols: &[&str]) -> Result<Table, Fail> {
    Table::new(meta, cols).map_err(|e| usage(&e))
}

fn run(args: &[String]) -> Result<(), Fail> {
    let (mut dir, mut quick, mut meta) = (None, false, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--quick" => quick = true,
            "--meta" => meta.push(
                it.next()
                    .ok_or_else(|| usage("--meta needs a value"))?
                    .clone(),
            ),
            s if s.starts_with("--") => return Err(usage(&format!("unknown flag {s}"))),
            s if dir.is_none() => dir = Some(s.to_owned()),
            _ => return Err(usage("one directory only")),
        }
    }
    let dir = dir.ok_or_else(|| usage("no directory"))?;
    // Refuse a debug build unless --quick.
    if cfg!(debug_assertions) && !quick {
        return Err(usage(
            "a full run needs a release build: use scripts/bench.sh",
        ));
    }
    // Check --meta before measuring.
    Table::new(&meta, &[]).map_err(|e| usage(&e))?;
    fs::create_dir_all(&dir).map_err(|e| (2, format!("create {dir}: {e}")))?;
    let plan = if quick { QUICK } else { FULL };
    meta.push(format!(
        "command: vme-bench run {dir}{}",
        if quick { " --quick" } else { "" }
    ));
    meta.push(format!(
        "build: {}",
        if cfg!(debug_assertions) {
            "debug (not comparable)"
        } else {
            "release (overflow checks on, as in Cargo.toml)"
        }
    ));
    meta.push(format!(
        "workload: synthetic market, workload RNG seed {SEED} (not a key), {} inputs",
        plan.inputs
    ));
    meta.push(format!(
        "clock read pair: p50 {} ns (included in every sample)",
        clock_overhead()
    ));
    meta.push(format!(
        "threads: {} (signature checks in replay and vme-verify; root rebuild)",
        vme_engine::par::threads()
    ));

    let w = market(SEED, plan.inputs).map_err(measured)?;

    let mut cols = vec!["operation", "samples"];
    cols.extend(COLUMNS);
    let mut t = table(&meta, &cols)?;
    for (op, mut samples) in apply_latency(&w) {
        let mut row = vec![op, samples.len().to_string()];
        row.extend(cells(&mut samples)?);
        t.push(row).map_err(measured)?;
    }
    write(&dir, "apply_latency.csv", &t)?;
    println!("apply latency: {} input kinds", t.rows.len());

    let mut scols = vec!["operation", "part", "samples"];
    scols.extend(COLUMNS);
    let mut t = table(&meta, &scols)?;
    for (op, s) in split_latency(&w) {
        for (part, mut samples) in [("check", s.check), ("apply_checked", s.apply)] {
            let mut row = vec![op.clone(), part.to_owned(), samples.len().to_string()];
            row.extend(cells(&mut samples)?);
            t.push(row).map_err(measured)?;
        }
    }
    write(&dir, "apply_split.csv", &t)?;
    println!("apply split: {} rows", t.rows.len());

    let mut t = table(&meta, &cols)?;
    let mut sig = signature_latency(&w);
    if sig.failed > 0 {
        return Err(measured(format!(
            "{} signature checks failed: the bench log is broken",
            sig.failed
        )));
    }
    let mut row = vec![
        "verify_strict on an order message".to_owned(),
        sig.samples.len().to_string(),
    ];
    row.extend(cells(&mut sig.samples)?);
    t.push(row).map_err(measured)?;
    write(&dir, "signature.csv", &t)?;
    println!("signature check: {} samples", sig.samples.len());

    let mut cols = vec![
        "resting_orders",
        "seen_entries",
        "leaves",
        "part",
        "samples",
    ];
    cols.extend(COLUMNS);
    let mut bmeta = meta.clone();
    bmeta.push(format!(
        "commit: books of {:?} resting orders from 64 accounts, {} checkpoints each, {} new resting orders (no fills) before each; kept tree as replay keeps it, rebuilt from every leaf as vme-verify does on top",
        plan.books, plan.rounds, ORDERS_PER_ROUND
    ));
    let mut t = table(&bmeta, &cols)?;
    for &size in plan.books {
        let b = commit_cost(size, plan.rounds).map_err(measured)?;
        for (part, mut samples) in [
            ("Checkpoint apply", b.checkpoint),
            ("commit root (kept tree)", b.commit_root),
            ("commit root (rebuilt)", b.full_root),
        ] {
            let mut row = vec![
                b.resting.to_string(),
                b.seen.to_string(),
                b.leaves.to_string(),
                part.to_owned(),
                samples.len().to_string(),
            ];
            row.extend(cells(&mut samples)?);
            t.push(row).map_err(measured)?;
        }
        println!("commit: {} resting orders", b.resting);
    }
    write(&dir, "commit.csv", &t)?;

    let tp = throughput(&w, plan.runs).map_err(measured)?;
    let mut t = table(
        &meta,
        &["what", "inputs", "runs", "inputs_per_sec", "median_ns"],
    )?;
    for (what, mut runs) in [
        ("replay", tp.replay),
        (
            "vme-verify checks (2 commit logs; output log; pinned keys)",
            tp.verify,
        ),
    ] {
        let n = runs.len();
        let m = median(&mut runs).ok_or_else(|| measured("no runs".into()))?;
        let rate = per_second(tp.inputs, m).unwrap_or(0);
        t.push(vec![
            what.to_owned(),
            tp.inputs.to_string(),
            n.to_string(),
            rate.to_string(),
            m.to_string(),
        ])
        .map_err(measured)?;
        println!("{what}: {rate} inputs/s");
    }
    write(&dir, "throughput.csv", &t)?;
    println!("wrote {} files to {dir}", FILES.len());
    Ok(())
}

/// Prints the report; fails if a file is missing, unreadable or from a
/// different run.
fn print_report(dir: &str) -> Result<(), Fail> {
    let files: Vec<(&str, Option<String>)> = FILES
        .iter()
        .map(|(name, _, _)| (*name, fs::read_to_string(format!("{dir}/{name}")).ok()))
        .collect();
    let r = report(&files);
    if !r.problems.is_empty() {
        return Err((1, format!("report refused: {}", r.problems.join("; "))));
    }
    let mut out = std::io::stdout().lock();
    out.write_all(r.text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| (2, format!("write the report: {e}")))
}
