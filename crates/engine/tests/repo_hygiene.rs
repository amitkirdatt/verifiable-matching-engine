//! Repository hygiene: README sections and tracked docs exist, and every
//! crate forbids unsafe code through the workspace lints.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    // crates/engine -> repo root
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(Path::to_path_buf)
        .expect("cannot locate repo root")
}

fn read(rel: &str) -> String {
    let p = repo_root().join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("missing {}: {e}", p.display()))
}

/// Lines of a TOML file with comments and surrounding whitespace removed.
fn toml_lines(rel: &str) -> Vec<String> {
    read(rel)
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

#[test]
fn readme_has_required_sections() {
    let readme = read("README.md");
    for heading in [
        "## What this is",
        "## Layout",
        "## Build",
        "## Test",
        "## Fuzz",
        "## Benchmark",
        "## What this does NOT prove",
    ] {
        assert!(
            readme.contains(heading),
            "README.md lacks section {heading:?}"
        );
    }
}

#[test]
fn required_docs_exist() {
    for f in ["docs/benchmarks.md", "results/README.md"] {
        assert!(repo_root().join(f).is_file(), "{f} is missing");
    }
}

#[test]
fn unsafe_forbidden_workspace_wide() {
    let root = toml_lines("Cargo.toml");
    assert!(
        root.iter()
            .any(|l| l.replace(' ', "") == "unsafe_code=\"forbid\""),
        "workspace Cargo.toml must set unsafe_code = \"forbid\""
    );

    // The design notes are untracked, so a fresh clone has none.
    let notes = fs::read_to_string(repo_root().join("docs/design_notes.md")).unwrap_or_default();
    let entries = fs::read_dir(repo_root().join("crates")).expect("read crates/");
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = format!("crates/{name}/Cargo.toml");
        if !repo_root().join(&rel).is_file() {
            continue;
        }
        let lines = toml_lines(&rel);
        let inherits = lines
            .windows(2)
            .any(|w| w[0] == "[lints]" && w[1].replace(' ', "") == "workspace=true");
        let justified = notes.contains(&format!("unsafe-justification: {name}"));
        assert!(
            inherits || justified,
            "{rel} must have `[lints] workspace = true` or be justified in design_notes.md"
        );
    }
}
