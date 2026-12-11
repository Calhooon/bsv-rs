//! What `bench.yml` says of whether the A/B's two trees built the same bench code (#1346): the
//! workflow's own step script, read from `.github/workflows/bench.yml` and run under `bash -e`
//! as a runner runs a `run:` block. Each side's bench binaries are planted where
//! `tools/layouts/measure.py` keeps them, one a layout, and `objcopy` is a script of this
//! test's own on the `PATH` that copies its input whole, so a binary's digest is that of its
//! planted file. No network; `bash` and `python3` are the runner's.
//!
//! Every scenario holds that the step ends with exit 0 (it judges nothing) and says exactly one
//! `builds:` line in the summary.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // checked fixtures for the gate itself

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const STEP: &str = "Say whether the two trees built the same bench code";

fn manifest() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The `run:` block of the step named `name`, as a runner hands it to its shell.
fn step_script(workflow: &str, name: &str) -> String {
    let start = workflow
        .find(&format!("      - name: {name}\n"))
        .unwrap_or_else(|| panic!("no step {name}"));
    let rest = &workflow[start..];
    let run = rest.find("        run: |\n").unwrap() + "        run: |\n".len();
    let mut script = String::new();
    for line in rest[run..].split_inclusive('\n') {
        if line.trim().is_empty() {
            script.push('\n');
        } else if let Some(body) = line.strip_prefix("          ") {
            script.push_str(body);
        } else {
            break;
        }
    }
    script
}

/// `objcopy -O binary --only-section=.text IN OUT`: OUT is IN whole, or nothing where IN's
/// name ends in `-no-text-L<k>`.
const FAKE_OBJCOPY: &str = r#"#!/usr/bin/env bash
[ "$1 $2 $3" = "-O binary --only-section=.text" ] || exit 9
case "$4" in
  *-no-text-L[0-9]) exit 1 ;;
esac
cp "$4" "$5"
"#;

/// The layouts each side is measured in, as the workflow's `AB_LAYOUTS`.
const LAYOUTS: usize = 3;

struct Runner {
    dir: PathBuf,
    path: String,
}

impl Runner {
    fn new(name: &str) -> Runner {
        let dir = std::env::temp_dir().join(format!(
            "bench-compare-builds-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["bin", "bench-results/base1", "bench-results/head1"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let path = dir.join("bin/objcopy");
        std::fs::write(&path, FAKE_OBJCOPY).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let path = format!(
            "{}:{}",
            dir.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        Runner { dir, path }
    }

    /// The side's attempt 1 as `tools/layouts/measure.py` keeps it: each bench's binary in
    /// each of `layouts`, `<bench>-L<k>` under `<side>1/bin`, holding its code and the layout.
    fn build(&self, side: &str, benches: &[(&str, &str)], layouts: &[usize]) {
        let kept = self.dir.join(format!("bench-results/{side}1/bin"));
        std::fs::create_dir_all(&kept).unwrap();
        for (bench, code) in benches {
            for k in layouts {
                std::fs::write(
                    kept.join(format!("{bench}-L{k}")),
                    format!("{code} in layout {k}"),
                )
                .unwrap();
            }
        }
    }

    /// Runs the step: its exit.
    fn step(&self) -> i32 {
        let workflow =
            std::fs::read_to_string(manifest().join("../../.github/workflows/bench.yml")).unwrap();
        let script = self.dir.join("step.sh");
        std::fs::write(&script, step_script(&workflow, STEP)).unwrap();
        Command::new("bash")
            .arg("-e")
            .arg(&script)
            .current_dir(manifest().join("../.."))
            .env("PATH", &self.path)
            .env("RESULTS", self.dir.join("bench-results"))
            .env("RUNNER_TEMP", &self.dir)
            .env("AB_LAYOUTS", LAYOUTS.to_string())
            .env("GITHUB_STEP_SUMMARY", self.dir.join("summary"))
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("RUSTFLAGS")
            .output()
            .unwrap()
            .status
            .code()
            .unwrap()
    }

    /// The step's exit 0 and its one summary line.
    fn line(&self) -> String {
        assert_eq!(self.step(), 0, "the step judges nothing");
        let summary = std::fs::read_to_string(self.dir.join("summary")).unwrap();
        let lines: Vec<&str> = summary.lines().collect();
        assert_eq!(lines.len(), 1, "one line: {summary}");
        assert!(lines[0].starts_with("builds: "), "{summary}");
        lines[0].to_owned()
    }

    fn record(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.dir.join("bench-results/builds.json")).unwrap())
            .unwrap()
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Every layout of `LAYOUTS`.
const ALL: [usize; LAYOUTS] = [0, 1, 2];

#[test]
fn two_trees_of_one_code_are_said_the_same_in_every_layout() {
    let runner = Runner::new("same");
    let benches = [("hash_bench", "code one"), ("wire_codec", "code two")];
    runner.build("base", &benches, &ALL);
    runner.build("head", &benches, &ALL);
    let line = "builds: same code (6 bench binaries in 3 layouts, each .text equal on both sides)";
    assert_eq!(runner.line(), line);
    let record = runner.record();
    assert_eq!(record["line"], line);
    for k in ALL {
        let name = format!("wire_codec-L{k}");
        let digest = record["text_sha256"]["base"][&name].as_str().unwrap();
        assert_eq!(digest.len(), 64);
        assert_eq!(record["text_sha256"]["head"][&name], digest);
    }
    // Each layout is its own binary: layout 1's digest is not layout 0's.
    assert_ne!(
        record["text_sha256"]["base"]["wire_codec-L0"],
        record["text_sha256"]["base"]["wire_codec-L1"]
    );
}

#[test]
fn a_bench_whose_code_differs_is_named_in_each_layout_with_the_count() {
    let runner = Runner::new("differ");
    runner.build(
        "base",
        &[("hash_bench", "one"), ("wire_codec", "two")],
        &ALL,
    );
    runner.build(
        "head",
        &[("hash_bench", "one"), ("wire_codec", "TWO")],
        &ALL,
    );
    assert_eq!(
        runner.line(),
        "builds: 3 of 6 bench binaries differ in their .text: wire_codec-L0, wire_codec-L1, wire_codec-L2"
    );
    let record = runner.record();
    assert_ne!(
        record["text_sha256"]["base"]["wire_codec-L0"],
        record["text_sha256"]["head"]["wire_codec-L0"]
    );
}

#[test]
fn a_bench_one_side_alone_built_is_named_apart() {
    let runner = Runner::new("alone");
    runner.build("base", &[("hash_bench", "one")], &ALL);
    runner.build("head", &[("hash_bench", "one"), ("numbers", "new")], &ALL);
    assert_eq!(
        runner.line(),
        "builds: same code (3 bench binaries in 3 layouts, each .text equal on both sides); on one side alone: numbers-L0, numbers-L1, numbers-L2"
    );
}

#[test]
fn a_digest_the_step_cannot_read_is_said_not_read_and_never_the_same() {
    let not_read = |runner: &Runner, why: &str| {
        let line = runner.line();
        assert!(line.starts_with("builds: NOT READ ("), "{line}");
        assert!(line.contains(why), "{line} should say {why}");
        assert_eq!(runner.record()["line"], line.as_str());
    };
    let benches = [("hash_bench", "one")];

    // No binary kept for a side: its attempt never reached the layouts.
    let runner = Runner::new("none-kept");
    runner.build("head", &benches, &ALL);
    not_read(&runner, "no bench binary of the base's attempt 1 was kept");

    // A side that kept fewer layouts than the attempts measure.
    let runner = Runner::new("one-layout");
    runner.build("base", &benches, &ALL);
    runner.build("head", &benches, &[0]);
    not_read(&runner, "the head's attempt 1 kept layouts [0], not 0 to 2");

    // An executable with no .text read.
    let runner = Runner::new("no-text");
    runner.build("base", &benches, &ALL);
    runner.build("head", &[("hash_bench-no-text", "one")], &ALL);
    not_read(
        &runner,
        "objcopy read no .text section of hash_bench-no-text-L0",
    );
}

#[test]
fn the_step_writes_its_line_where_no_results_folder_was_made() {
    let runner = Runner::new("no-results");
    std::fs::remove_dir_all(runner.dir.join("bench-results")).unwrap();
    let line = runner.line();
    assert!(
        line.starts_with("builds: NOT READ (no bench binary of the base's attempt 1 was kept"),
        "{line}"
    );
}
