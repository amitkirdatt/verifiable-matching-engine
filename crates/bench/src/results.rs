//! Results files and the report generated from them. A results file is CSV:
//! `#` lines first, then one header line, then rows.

use std::fmt::Write as _;

/// One results file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    /// The `#` lines, without the `# `.
    pub meta: Vec<String>,
    /// Column names.
    pub columns: Vec<String>,
    /// Rows, each as long as `columns`.
    pub rows: Vec<Vec<String>>,
}

impl Table {
    /// A table with these columns and no rows; fails on a control character
    /// in a meta line, or a comma or control character in a column name.
    pub fn new(meta: &[String], columns: &[&str]) -> Result<Self, String> {
        if let Some(m) = meta.iter().find(|m| m.chars().any(char::is_control)) {
            return Err(format!("meta line {m:?} has a control character"));
        }
        if let Some(c) = columns
            .iter()
            .find(|c| c.contains(',') || c.chars().any(char::is_control))
        {
            return Err(format!("column {c:?} has a comma or control character"));
        }
        Ok(Table {
            meta: meta.to_vec(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            rows: Vec::new(),
        })
    }

    /// Adds a row; fails on a wrong length or a comma or newline in a field.
    pub fn push(&mut self, row: Vec<String>) -> Result<(), String> {
        if row.len() != self.columns.len() {
            return Err(format!("row {row:?} does not match {:?}", self.columns));
        }
        if row
            .iter()
            .any(|f| f.contains(',') || f.chars().any(char::is_control))
        {
            return Err(format!("row {row:?} has a comma or control character"));
        }
        self.rows.push(row);
        Ok(())
    }

    /// The CSV text.
    #[must_use]
    pub fn to_csv(&self) -> String {
        let mut s = String::new();
        for m in &self.meta {
            let _ = writeln!(s, "# {m}");
        }
        let _ = writeln!(s, "{}", self.columns.join(","));
        for r in &self.rows {
            let _ = writeln!(s, "{}", r.join(","));
        }
        s
    }

    /// Parses CSV text written by [`Table::to_csv`].
    pub fn parse(text: &str) -> Result<Table, String> {
        let mut t = Table::default();
        let mut lines = text.lines();
        for line in lines.by_ref() {
            if let Some(m) = line.strip_prefix("# ") {
                t.meta.push(m.to_owned());
            } else {
                t.columns = line.split(',').map(str::to_owned).collect();
                break;
            }
        }
        if t.columns.is_empty() || t.columns.iter().all(String::is_empty) {
            return Err("no header line".into());
        }
        for line in lines.filter(|l| !l.is_empty()) {
            let row: Vec<String> = line.split(',').map(str::to_owned).collect();
            if row.len() != t.columns.len() {
                return Err(format!("row {line:?} does not match the header"));
            }
            t.rows.push(row);
        }
        Ok(t)
    }

    /// The value of `column` in `row`, if both exist.
    #[must_use]
    pub fn get(&self, row: &[String], column: &str) -> Option<String> {
        let i = self.columns.iter().position(|c| c == column)?;
        row.get(i).cloned()
    }
}

/// `s` safe to copy into markdown: no HTML, no code spans, no table
/// cells broken by `|`.
#[must_use]
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '|' => out.push_str("&#124;"),
            '`' => out.push_str("&#96;"),
            c => out.push(c),
        }
    }
    out
}

/// Nanoseconds as microseconds with one decimal, in integers ("12.3").
#[must_use]
pub fn micros(ns: &str) -> String {
    match ns.parse::<u64>() {
        Ok(n) => {
            let tenths = n.saturating_add(50).checked_div(100).unwrap_or(0);
            format!(
                "{}.{}",
                tenths.checked_div(10).unwrap_or(0),
                tenths.checked_rem(10).unwrap_or(0)
            )
        }
        Err(_) => ns.to_owned(),
    }
}

/// A markdown table from `t`: the `keep` columns as they are, then every
/// column ending in `_ns` converted to µs.
#[must_use]
pub fn markdown(t: &Table, keep: &[&str]) -> String {
    let ns: Vec<&String> = t.columns.iter().filter(|c| c.ends_with("_ns")).collect();
    let mut head: Vec<String> = keep.iter().map(|c| (*c).replace('_', " ")).collect();
    head.extend(
        ns.iter()
            .map(|c| format!("{} (µs)", c.trim_end_matches("_ns").replace('_', " "))),
    );
    let mut s = String::new();
    let _ = writeln!(s, "| {} |", head.join(" | "));
    let _ = writeln!(s, "|{}", "---|".repeat(head.len()));
    for r in &t.rows {
        let mut cells: Vec<String> = keep
            .iter()
            .map(|c| escape(&t.get(r, c).unwrap_or_default()))
            .collect();
        cells.extend(
            ns.iter()
                .map(|c| escape(&micros(&t.get(r, c).unwrap_or_default()))),
        );
        let _ = writeln!(s, "| {} |", cells.join(" | "));
    }
    s
}

/// The files `vme-bench run` writes, the report section each gets, and
/// the columns kept as they are.
pub const FILES: [(&str, &str, &[&str]); 5] = [
    (
        "apply_latency.csv",
        "Per-input `Engine::apply` latency",
        &["operation", "samples"],
    ),
    (
        "apply_split.csv",
        "`Engine::apply` split: `check` (stateless checks, signature included) and `apply_checked` (seen-set, caps, matching)",
        &["operation", "part", "samples"],
    ),
    (
        "signature.csv",
        "Signature check alone (`verify_strict` on an order message)",
        &["operation", "samples"],
    ),
    (
        "commit.csv",
        "Checkpoint and commit root against state size",
        &[
            "resting_orders",
            "seen_entries",
            "leaves",
            "part",
            "samples",
        ],
    ),
    (
        "throughput.csv",
        "Whole-log throughput (median of the runs)",
        &["what", "inputs", "runs", "inputs_per_sec"],
    ),
];

/// The meta lines that name one run: files from one run agree on them.
const RUN_KEYS: [&str; 4] = ["date (UTC):", "command:", "rustc:", "machine:"];

/// A generated report, and what is wrong with the files it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The markdown.
    pub text: String,
    /// Missing or unreadable files, and files from a different run than
    /// the first; empty if the report is whole.
    pub problems: Vec<String>,
}

const PREAMBLE: &str = "<!-- GENERATED by `vme-bench report results` (scripts/bench.sh) from the
     files in results/. Do not edit by hand. -->

# Benchmarks

Numbers from one machine, one synthetic workload and one build.
They are not a latency guarantee and are not
comparable with any exchange. Latencies are nearest-rank percentiles in
microseconds; each includes one clock read pair (the `clock read pair`
line under each table gives its cost). A percentile is `n/a`
when there are too few samples for it to differ from the maximum.

How to read them:

- Every signed order and cancel is checked with Ed25519 inside
  `Engine::apply`, and that check takes most of its time. The split
  table times the two halves of `apply` separately: `check` (ranges,
  registry, expiry, window, signature) and `apply_checked` (seen-set,
  caps, matching). For orders and cancels, `apply_checked` is the
  seen-set, the caps and matching together; for a finalize or rollback
  it is the balance moves and any matching again.
- Whole-log throughput is lower than the per-input numbers suggest:
  `replay` also hashes every record into the chain and brings the
  Merkle tree up to date at every checkpoint, and `vme-verify` replays,
  audits every event and rebuilds every committed root from all the
  leaves on top.
- `replay` and `vme-verify` check signatures on several threads, ahead
  of the matching; the per-input tables time one
  input at a time on one thread, and the `threads` line gives the
  thread count.
- The commit table times the root two ways:
  `kept tree` rehashes only the leaves changed since the last
  checkpoint, as `replay` does; `rebuilt` hashes every leaf and builds
  the tree from scratch, on several threads, which
  `vme-verify` does on top of keeping the tree. Each round adds 10
  resting orders and no fills, so the kept-tree row is a light case. In
  this workload the state is mostly seen-set
  entries (about 60 000 inputs fall in one 5-minute window), and the
  commit table grows the book and the seen-set together, so it cannot
  tell them apart.
";

/// The report: a generated-file notice, then one section per results file,
/// with its `#` lines and its table, escaped for markdown.
#[must_use]
pub fn report(files: &[(&str, Option<String>)]) -> Report {
    let mut s = String::from(PREAMBLE);
    let mut problems = Vec::new();
    let mut first_run: Option<Vec<String>> = None;
    for (name, title, keep) in FILES {
        let _ = write!(s, "\n## {title}\n\nFrom `results/{name}`.\n\n");
        let text = files
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, t)| t.as_ref());
        match text.map(|t| Table::parse(t)) {
            Some(Ok(t)) => {
                let run: Vec<String> = t
                    .meta
                    .iter()
                    .filter(|m| RUN_KEYS.iter().any(|k| m.starts_with(k)))
                    .cloned()
                    .collect();
                match &first_run {
                    None => first_run = Some(run),
                    Some(f) if *f != run => {
                        problems.push(format!("{name} is from a different run"));
                    }
                    Some(_) => {}
                }
                for m in &t.meta {
                    let _ = writeln!(s, "- {}", escape(m));
                }
                let _ = write!(s, "\n{}", markdown(&t, keep));
            }
            Some(Err(e)) => {
                problems.push(format!("{name}: {e}"));
                let _ = writeln!(s, "Could not read it: {}.", escape(&e));
            }
            None => {
                problems.push(format!("{name} is missing"));
                let _ = writeln!(s, "Missing: run `scripts/bench.sh`.");
            }
        }
    }
    Report { text: s, problems }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_round_trips_and_refuses_bad_rows() {
        let mut t = Table::new(&["made by a test".into()], &["operation", "p50_ns"]).unwrap();
        t.push(vec!["cancel".into(), "1234".into()]).unwrap();
        assert!(t.push(vec!["a,b".into(), "1".into()]).is_err());
        assert!(t.push(vec!["short".into()]).is_err());
        assert_eq!(Table::parse(&t.to_csv()), Ok(t.clone()));
        assert!(Table::parse("# only meta\n").is_err());
        assert!(Table::parse("a,b\n1\n").is_err());
    }

    /// `--meta`, directory and column text cannot add a line to a results
    /// file, and the report escapes what it copies.
    #[test]
    fn meta_and_columns_cannot_inject_lines_or_markup() {
        assert!(Table::new(&["x\nfake,1".into()], &["operation"]).is_err());
        assert!(Table::new(&["x\r".into()], &["operation"]).is_err());
        assert!(Table::new(&["ok".into()], &["a\nb"]).is_err());
        assert!(Table::new(&["ok".into()], &["a,b"]).is_err());
        let mut t = Table::new(&["<!-- `x` | y".into()], &["operation", "samples"]).unwrap();
        t.push(vec!["a|b".into(), "1".into()]).unwrap();
        let r = report(&[("apply_latency.csv", Some(t.to_csv()))]);
        assert!(!r.text.contains("<!-- `x`"));
        assert!(r.text.contains("&lt;!-- &#96;x&#96; &#124; y"));
        assert!(r.text.contains("| a&#124;b | 1 |"));
    }

    /// The report says when it is incomplete or mixes runs.
    #[test]
    fn the_report_flags_missing_files_and_mixed_runs() {
        let meta = |d: &str| {
            vec![
                format!("date (UTC): {d}"),
                "command: vme-bench run r".to_owned(),
            ]
        };
        let file = |d: &str| {
            let mut t = Table::new(&meta(d), &["operation", "samples"]).unwrap();
            t.push(vec!["a".into(), "1".into()]).unwrap();
            Some(t.to_csv())
        };
        let all = |dates: [&str; FILES.len()]| -> Vec<(&str, Option<String>)> {
            FILES
                .iter()
                .zip(dates)
                .map(|((n, _, _), d)| (*n, file(d)))
                .collect()
        };
        let whole = report(&all(["d1"; FILES.len()]));
        assert!(whole.problems.is_empty(), "{:?}", whole.problems);
        let mut dates = ["d1"; FILES.len()];
        dates[2] = "d2";
        let mixed = report(&all(dates));
        assert_eq!(mixed.problems.len(), 1, "{:?}", mixed.problems);
        let mut missing = all(["d1"; FILES.len()]);
        missing.pop();
        assert_eq!(report(&missing).problems.len(), 1);
        let mut bad = all(["d1"; FILES.len()]);
        let sig = bad.iter().position(|(n, _)| *n == "signature.csv").unwrap();
        bad.push(("signature.csv", None));
        bad.swap_remove(sig);
        assert_eq!(report(&bad).problems.len(), 1);
    }

    #[test]
    fn microseconds_are_rounded_to_a_tenth() {
        assert_eq!(micros("1234"), "1.2");
        assert_eq!(micros("1250"), "1.3");
        assert_eq!(micros("49"), "0.0");
        assert_eq!(micros("12345678"), "12345.7");
        assert_eq!(micros("n/a"), "n/a");
    }

    #[test]
    fn the_report_has_every_section_and_every_row() {
        let mut t = Table::new(&["meta line".into()], &["operation", "samples", "p50_ns"]).unwrap();
        t.push(vec!["cancel".into(), "3".into(), "2000".into()])
            .unwrap();
        t.push(vec!["checkpoint".into(), "1".into(), "90000".into()])
            .unwrap();
        let r = report(&[("apply_latency.csv", Some(t.to_csv()))]).text;
        assert!(r.starts_with("<!-- GENERATED"));
        for (_, title, _) in FILES {
            assert!(r.contains(title));
        }
        assert!(r.contains("| cancel | 3 | 2.0 |"));
        assert!(r.contains("| checkpoint | 1 | 90.0 |"));
        assert!(r.contains("- meta line"));
        assert_eq!(r.matches("Missing:").count(), FILES.len() - 1);
    }
}
