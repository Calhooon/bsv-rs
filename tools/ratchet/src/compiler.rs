use crate::allowances::{Allowances, Cover};
use crate::details::{Details, Diagnostic};
use crate::record::{module_of, Record};
use crate::{tree, Result, TOOLCHAIN};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

fn command(root: &Path, source: &Path) -> Result<Command> {
    let target =
        std::env::var_os("CARGO_TARGET_DIR").ok_or("set CARGO_TARGET_DIR outside the checkout")?;
    // Separate the library cache from the tool's cache, also avoiding a Cargo
    // target-lock deadlock when the integration test invokes this command.
    let target = tree::outside_checkout(&Path::new(&target).join("ratchet-library"), root)?;
    let mut command = Command::new("cargo");
    command
        .arg(format!("+{TOOLCHAIN}"))
        .current_dir(source)
        .env("CARGO_TARGET_DIR", target)
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TERM_COLOR", "never")
        .env("RUSTFLAGS", "")
        .env("CARGO_ENCODED_RUSTFLAGS", "")
        .env_remove("RUSTDOCFLAGS")
        .env_remove("CARGO_ENCODED_RUSTDOCFLAGS")
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env_remove("CARGO_BUILD_TARGET");
    Ok(command)
}

/// The key a diagnostic is counted by (its code, and its primary sites with its message) and
/// the site `--details` lists for it.
type Found = BTreeMap<(String, String), Diagnostic>;

/// Only root-library diagnostics count; a unique primary site is one warning.
fn diagnostics(bytes: &[u8]) -> Result<Found> {
    let mut found = BTreeMap::new();
    for line in bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let message: Value = serde_json::from_slice(line)?;
        if message["reason"] != "compiler-message"
            || message["target"]["name"] != "bsv_rs"
            || !message["target"]["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "lib"))
        {
            continue;
        }
        let diagnostic = &message["message"];
        if diagnostic["level"] != "warning" {
            continue;
        }
        let Some(code) = diagnostic["code"]["code"].as_str() else {
            continue;
        };
        let mut sites = Vec::new();
        let mut primary = Vec::new();
        if let Some(spans) = diagnostic["spans"].as_array() {
            for span in spans.iter().filter(|span| span["is_primary"] == true) {
                sites.push(format!(
                    "{}:{}:{}",
                    span["file_name"], span["line_start"], span["column_start"]
                ));
                primary.push((
                    span["file_name"].as_str().unwrap_or_default().to_string(),
                    span["line_start"].as_u64().unwrap_or_default(),
                    span["column_start"].as_u64().unwrap_or_default(),
                ));
            }
        }
        sites.sort();
        primary.sort();
        let (file, line, column) = primary.into_iter().next().unwrap_or_default();
        let site = Diagnostic {
            lint: code.into(),
            file,
            line: usize::try_from(line)?,
            column: usize::try_from(column)?,
            message: diagnostic["message"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        };
        found
            .entry((
                code.into(),
                format!("{}:{}", sites.join(";"), diagnostic["message"]),
            ))
            .or_insert(site);
    }
    Ok(found)
}

fn run(mut command: Command, label: &str) -> Result<Found> {
    eprintln!("ratchet: {label}");
    let output = command.output()?;
    if !output.status.success() {
        // Do not print compiler excerpts, which can contain literal input data.
        return Err(format!(
            "{label} failed ({}); no measurement was recorded. If the root Cargo.toml's \
             dependencies changed, the library lock is stale: refresh \
             tools/ratchet/library.Cargo.lock (docs/RATCHETS.md, \"When a dependency changes\")",
            output.status
        )
        .into());
    }
    diagnostics(&output.stdout)
}

/// Refuses a host whose pointers are not 64 bits wide (`wide` false), before any build.
fn refuse_narrow_host(wide: bool) -> Result<()> {
    if wide {
        Ok(())
    } else {
        Err("the compiler counters are measured on a 64-bit host alone".into())
    }
}

/// Whether a pedantic site of the first run stands under an allowance that states its reason.
/// A site the second run (the crate's own levels) still reports has none. A site it no longer
/// reports is allowed by something: the innermost attribute naming the lint or the group decides
/// by its reason; with no such attribute, `Cargo.toml`'s table must allow the lint with its
/// reason above it, and a site allowed by neither (a lint allowed by default, an allowance this
/// reading cannot see) has none.
fn allowed(site: &Diagnostic, at_own_levels: bool, allowances: &Allowances) -> bool {
    if at_own_levels {
        return false;
    }
    match allowances.cover(&site.file, site.line, &[&site.lint, "clippy::pedantic"]) {
        Cover::Reasoned => true,
        Cover::Unreasoned => false,
        Cover::None => allowances.table_reason(&site.lint) == Some(true),
    }
}

/// The compiler counters, each diagnostic filed under the module of the file its site names, and
/// in `details` the diagnostics behind them; a pedantic site is split by `allowed`, by a second
/// Clippy run at the crate's own lint levels and the tree's `allowances`. The counts are made by
/// the same lines whether or not a caller writes the sites. A counted diagnostic at no file under
/// `src/` stops the measurement, naming the file: no count is left without a module.
pub fn measure(
    source: &Path,
    root: &Path,
    allowances: &Allowances,
    record: &mut Record,
    details: &mut Details,
) -> Result<()> {
    // The compiler counters read the library as built for this host; its code under a 32-bit
    // `cfg` is compiled on no host the check runs on, so a 32-bit host would
    // read other counts. It is refused, never measured.
    refuse_narrow_host(cfg!(target_pointer_width = "64"))?;
    let config = source.join("ratchet-clippy");
    std::fs::create_dir(&config)?;
    let original = match std::fs::read_to_string(source.join("clippy.toml")) {
        Ok(config) => config,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error.into()),
    };
    let original = original
        .lines()
        .filter(|line| {
            !line
                .trim_start()
                .starts_with("cognitive-complexity-threshold")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let config_text = format!("cognitive-complexity-threshold = 25\n{original}\n");
    std::fs::write(config.join("clippy.toml"), config_text)?;

    // The head and the base build in one folder, their dependencies' builds shared. Their
    // crates share one unit hash, and a base unpacked by `git archive` is dated older than the
    // head's build, so cargo can replay the other tree's diagnostics as this one's (the config
    // written above makes Clippy's unit stale today, rustdoc's is rebuilt; neither is a promise):
    // the crate's own artifacts are removed first (`a_warning_planted_in_one_tree_is_counted_...`).
    let mut clean = command(root, source)?;
    clean.args(["clean", "--locked", "--quiet", "--package", "bsv-rs"]);
    run(clean, "cargo clean (the crate's own artifacts)")?;
    let mut clippy = command(root, source)?;
    clippy
        .args([
            "clippy",
            "--locked",
            "--lib",
            "--all-features",
            "--message-format=json",
            "--",
            "--cap-lints",
            "allow",
            "--force-warn",
            "clippy::pedantic",
            "--force-warn",
            "clippy::cognitive_complexity",
        ])
        .env("CLIPPY_CONF_DIR", &config);
    let clippy = run(clippy, "cargo clippy (pedantic, cognitive complexity >25)")?;
    // The second run reads the crate at its own lint levels (the table, the attributes), each
    // capped at a warning so a denied lint is reported, never a stop: a pedantic site it reports
    // has no allowance. The crate's artifacts are removed again so no diagnostic is replayed.
    let mut clean = command(root, source)?;
    clean.args(["clean", "--locked", "--quiet", "--package", "bsv-rs"]);
    run(clean, "cargo clean (the crate's own artifacts)")?;
    let mut own = command(root, source)?;
    own.args([
        "clippy",
        "--locked",
        "--lib",
        "--all-features",
        "--message-format=json",
        "--",
        "--cap-lints",
        "warn",
    ])
    .env("CLIPPY_CONF_DIR", &config);
    let own = run(own, "cargo clippy (the crate's own levels)")?;
    for (key, site) in &clippy {
        let code = &key.0;
        if code == "clippy::cognitive_complexity" {
            record
                .module(&module_of(&site.file)?)
                .metrics
                .cognitive_complexity_over_25 += 1;
            details.cognitive_complexity_over_25.push(site.clone());
        } else if code.starts_with("clippy::") {
            let metrics = &mut record.module(&module_of(&site.file)?).metrics;
            if allowed(site, own.contains_key(key), allowances) {
                metrics.pedantic_allowed += 1;
                details.pedantic_allowed.push(site.clone());
            } else {
                metrics.pedantic_no_allowance += 1;
                details.pedantic_no_allowance.push(site.clone());
            }
        }
    }

    let mut doc = command(root, source)?;
    doc.args([
        "doc",
        "--locked",
        "--no-deps",
        "--lib",
        "--all-features",
        "--message-format=json",
    ])
    .env(
        "RUSTDOCFLAGS",
        "--cap-lints allow --force-warn missing_docs",
    );
    let doc = run(doc, "cargo doc (missing_docs)")?;
    for ((code, _), site) in &doc {
        if code == "missing_docs" {
            record.module(&module_of(&site.file)?).metrics.missing_docs += 1;
            details.missing_docs.push(site.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_narrow_host_is_refused_before_any_build() {
        assert!(refuse_narrow_host(true).is_ok());
        assert_eq!(
            refuse_narrow_host(false)
                .err()
                .map(|error| error.to_string())
                .as_deref(),
            Some("the compiler counters are measured on a 64-bit host alone")
        );
    }

    /// The real builds of this module's tests one at a time: each reads the build folder the
    /// others write, as the head and the base of one run do.
    static BUILDS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A library named as this crate is, its `src/lib.rs` the text `code`, every file dated at
    /// the clock's reading or, for a base unpacked by `git archive`, at an old commit's time.
    fn library(code: &str, from_an_old_commit: bool) -> Result<crate::tree::Tree> {
        let fixture = crate::test_support::fixture()?;
        let files = [
            (
                "Cargo.toml",
                "[package]\nname = \"bsv-rs\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n",
            ),
            (
                "Cargo.lock",
                "version = 4\n[[package]]\nname = \"bsv-rs\"\nversion = \"0.0.0\"\n",
            ),
            ("src/lib.rs", code),
        ];
        for (name, text) in files {
            std::fs::write(fixture.path.join(name), text)?;
            if from_an_old_commit {
                std::fs::File::options()
                    .write(true)
                    .open(fixture.path.join(name))?
                    .set_modified(
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000),
                    )?;
            }
        }
        Ok(fixture)
    }

    /// The measurement of the tree at `path` by the real compiler.
    fn measured(path: &Path) -> Result<(Record, Details)> {
        let mut record = Record::default();
        let mut details = Details::default();
        measure(
            path,
            &std::env::current_dir()?,
            &Allowances::read(path)?,
            &mut record,
            &mut details,
        )?;
        Ok((record, details))
    }

    /// The tree's pedantic warnings and missing docs: what Clippy and what rustdoc count.
    fn counted(tree: &crate::tree::Tree) -> Result<(usize, usize)> {
        let metrics = measured(&tree.path)?.0.totals().metrics;
        Ok((
            metrics.pedantic_no_allowance + metrics.pedantic_allowed,
            metrics.missing_docs,
        ))
    }

    /// A run measures the head, then the base, into one build folder. The two trees' crates
    /// share one unit hash and the base's files are older than the head's build, so cargo can
    /// replay the head's diagnostics as the base's. Two things prevent it: the config `measure`
    /// writes into each tree, an input of Clippy's unit, and the clean of the crate's own
    /// artifacts. This test is red with both gone (the config shared and written once, and no
    /// clean); with the clean alone removed it stays green, so it holds the property, not the
    /// clean by itself. A warning planted in one tree is counted for that tree alone, in either
    /// tree.
    #[test]
    fn a_warning_planted_in_one_tree_is_counted_for_that_tree_alone_in_both_orders() -> Result<()> {
        let _one = BUILDS.lock().map_err(|_| "a build test panicked")?;
        // a truncating cast (pedantic) and no docs (missing_docs, the crate's and the function's)
        let warned = "#[must_use]\npub fn narrow(value: u64) -> u32 { value as u32 }\n";
        let clean = "//! A library.\n/// The value.\n#[must_use]\npub fn narrow(value: u32) -> u32 { value }\n";
        // the warning at the head: the base measured after it reads none
        let head = library(warned, false)?;
        let base = library(clean, true)?;
        let (planted, at_base) = (counted(&head)?, counted(&base)?);
        assert!(planted.0 > 0 && planted.1 > 0, "planted: {planted:?}");
        assert_eq!(at_base, (0, 0), "planted at the head, read at the base");
        // the warning at the base: the base measured after the head reads it
        let head = library(clean, false)?;
        let base = library(warned, true)?;
        assert_eq!(
            (counted(&head)?, counted(&base)?),
            ((0, 0), planted),
            "planted at the base"
        );
        Ok(())
    }

    /// A library of one function above the cognitive complexity of 25, with no docs and every
    /// counted lint allowed, measured by the real compiler.
    fn branching_library() -> Result<(Record, Details)> {
        let _one = BUILDS.lock().map_err(|_| "a build test panicked")?;
        let fixture = crate::test_support::fixture()?;
        std::fs::write(
            fixture.path.join("Cargo.toml"),
            "[package]\nname = \"bsv-rs\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n",
        )?;
        std::fs::write(
            fixture.path.join("Cargo.lock"),
            "version = 4\n[[package]]\nname = \"bsv-rs\"\nversion = \"0.0.0\"\n",
        )?;
        let mut code = String::from("#![allow(missing_docs, clippy::pedantic, clippy::cognitive_complexity)]\npub fn branches(mut value: u32) -> u32 {\n");
        // Above 25 but below Clippy's default 30, to exercise our config too.
        for number in 0..26 {
            code.push_str(&format!("if value == {number} {{ value += 1; }}\n"));
        }
        code.push_str("value\n}\n");
        std::fs::write(fixture.path.join("src/lib.rs"), code)?;
        measured(&fixture.path)
    }

    #[test]
    fn real_compiler_reports_all_requested_warning_groups_despite_allows() -> Result<()> {
        let (record, details) = branching_library()?;
        // Every count is filed under the module of its site: `crate`, for `src/lib.rs`.
        assert_eq!(record.modules.keys().collect::<Vec<_>>(), ["crate"]);
        let metrics = record.totals().metrics;
        assert!(metrics.cognitive_complexity_over_25 > 0);
        assert!(metrics.missing_docs >= 2);
        // The crate's allowance of the group states no reason: its sites have none.
        assert!(metrics.pedantic_no_allowance > 0);
        assert_eq!(metrics.pedantic_allowed, 0);
        // every counted diagnostic is listed, at a file of the library
        assert_eq!(
            details.cognitive_complexity_over_25.len(),
            metrics.cognitive_complexity_over_25
        );
        assert_eq!(details.missing_docs.len(), metrics.missing_docs);
        assert_eq!(
            details.pedantic_no_allowance.len(),
            metrics.pedantic_no_allowance
        );
        assert!(details
            .pedantic_no_allowance
            .iter()
            .chain(&details.missing_docs)
            .all(|site| site.file == "src/lib.rs" && site.line > 0));
        Ok(())
    }

    /// A library of four truncating casts, measured by the real compiler under the lint table
    /// `lints`: one under no allowance, one under an attribute with no reason, one under an
    /// attribute with its reason, and one whose lint is `wildcard_imports`'s cousin left to the
    /// table. `inner` stands before the crate's first line, so no line moves. Each pedantic site
    /// is listed by the function it stands in.
    fn casts(lints: &str, inner: &str) -> Result<(Vec<String>, Vec<String>)> {
        let _one = BUILDS.lock().map_err(|_| "a build test panicked")?;
        let fixture = crate::test_support::fixture()?;
        std::fs::write(
            fixture.path.join("Cargo.toml"),
            format!("[package]\nname = \"bsv-rs\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n{lints}"),
        )?;
        std::fs::write(
            fixture.path.join("Cargo.lock"),
            "version = 4\n[[package]]\nname = \"bsv-rs\"\nversion = \"0.0.0\"\n",
        )?;
        let code = "//! A library.\n\
            /// None.\n#[must_use]\npub fn none(value: u64) -> u32 { value as u32 }\n\
            /// Bare.\n#[must_use]\n#[allow(clippy::cast_possible_truncation)]\npub fn bare(value: u64) -> u32 { value as u32 }\n\
            /// Kept.\n#[must_use]\n#[allow(clippy::cast_possible_truncation, reason = \"kept\")]\npub fn kept(value: u64) -> u32 { value as u32 }\n\
            /// Signed.\n#[must_use]\npub fn signed(value: i64) -> u64 { value as u64 }\n";
        std::fs::write(fixture.path.join("src/lib.rs"), format!("{inner}{code}"))?;
        let (_, details) = measured(&fixture.path)?;
        std::fs::remove_dir_all(&fixture.path)?;
        let lines = |sites: &[Diagnostic]| {
            let mut lines: Vec<String> = sites
                .iter()
                .map(|site| format!("{}:{}", site.lint, site.line))
                .collect();
            lines.sort();
            lines
        };
        Ok((
            lines(&details.pedantic_no_allowance),
            lines(&details.pedantic_allowed),
        ))
    }

    /// A pedantic site with no allowance (the lint allowed by default, or reported at the
    /// crate's own levels), and one under an allowance that states no reason, are sites with no
    /// allowance; an attribute's reason, or the table's comment above the lint, puts a site
    /// under one.
    #[test]
    fn a_pedantic_site_with_no_allowance_fails_1332() -> Result<()> {
        // No table: the pedantic lints are allowed by default, which is no allowance.
        let (none, kept) = casts("", "")?;
        assert_eq!(
            none,
            [
                "clippy::cast_possible_truncation:4",
                "clippy::cast_possible_truncation:8",
                "clippy::cast_sign_loss:15",
            ]
        );
        assert_eq!(kept, ["clippy::cast_possible_truncation:12"]);
        // The group denied, the sign's lint allowed by the table with its reason above.
        let table = "[lints.clippy]\npedantic = { level = \"deny\", priority = -1 }\n# a reason\ncast_sign_loss = \"allow\"\n";
        let (none, kept) = casts(table, "")?;
        assert_eq!(
            none,
            [
                "clippy::cast_possible_truncation:4",
                "clippy::cast_possible_truncation:8",
            ]
        );
        assert_eq!(
            kept,
            [
                "clippy::cast_possible_truncation:12",
                "clippy::cast_sign_loss:15",
            ]
        );
        // The table's allowance with no comment above it states no reason.
        let bare = "[lints.clippy]\npedantic = { level = \"deny\", priority = -1 }\ncast_sign_loss = \"allow\"\n";
        let (none, _) = casts(bare, "")?;
        assert!(
            none.contains(&"clippy::cast_sign_loss:15".to_string()),
            "{none:?}"
        );
        // The crate's root denies the lint the table allows with its reason: the crate's own
        // levels report the site, which has no allowance.
        let (none, kept) = casts(table, "#![deny(clippy::cast_sign_loss)] ")?;
        assert!(
            none.contains(&"clippy::cast_sign_loss:15".to_string()),
            "{none:?}"
        );
        assert_eq!(kept, ["clippy::cast_possible_truncation:12"]);
        Ok(())
    }

    /// A site of `cognitive_complexity_over_25` or `missing_docs` the compiler reports fails the
    /// check, though the base holds the same count.
    #[test]
    fn a_cognitive_or_missing_docs_site_fails_though_the_base_holds_it() -> Result<()> {
        let (record, details) = branching_library()?;
        let mut totals = record.totals();
        totals.duplicate_ceiling = Some(totals.metrics.duplicate_windows_40);
        let hard = details.hard_limit_failures(&totals.metrics);
        for (name, count) in [
            (
                "cognitive_complexity_over_25",
                totals.metrics.cognitive_complexity_over_25,
            ),
            ("missing_docs", totals.metrics.missing_docs),
        ] {
            assert!(count > 0, "{name}");
            let refusal = format!(
                "{name}: {count} > 0 (+{count}); a hard limit, held at 0 whatever the base holds"
            );
            assert!(hard.contains(&refusal), "{name}: {hard:?}");
            let sites = hard
                .iter()
                .filter(|line| line.starts_with(&format!("{name}: src/lib.rs:")))
                .count();
            assert_eq!(sites, count, "{name}: {hard:?}");
        }
        let (lines, passed) = crate::judge(&totals, Some(("BASE", &totals)), hard.clone());
        assert!(!passed);
        assert_eq!(lines, hard);
        Ok(())
    }

    #[test]
    fn diagnostics_are_deduplicated_and_scoped_to_the_library() -> Result<()> {
        let diagnostic = json!({
            "reason": "compiler-message", "target": {"name": "bsv_rs", "kind": ["lib"]},
            "message": {"level": "warning", "code": {"code": "missing_docs"}, "message": "missing documentation",
                "spans": [{"is_primary": true, "file_name": "src/lib.rs", "line_start": 2, "column_start": 1}]}
        });
        let mut dependency = diagnostic.clone();
        dependency["target"]["name"] = json!("dependency");
        let mut binary = diagnostic.clone();
        binary["target"]["kind"] = json!(["bin"]);
        let bytes = format!("{diagnostic}\n{diagnostic}\n{dependency}\n{binary}\n");
        let found = diagnostics(bytes.as_bytes())?;
        assert_eq!(found.len(), 1);
        assert_eq!(
            found.values().next(),
            Some(&Diagnostic {
                lint: "missing_docs".into(),
                file: "src/lib.rs".into(),
                line: 2,
                column: 1,
                message: "missing documentation".into(),
            })
        );
        assert!(diagnostics(b"not json\n").is_err());
        Ok(())
    }
}
