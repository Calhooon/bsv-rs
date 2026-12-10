//! What `bench.yml` says of whether the A/B's two trees built the same bench code (#1346): the
//! workflow's own step script, read from `.github/workflows/bench.yml` and run under `bash -e`
//! as a runner runs a `run:` block. `cargo` and `objcopy` are scripts of this test's own on the
//! `PATH`: `cargo` records how it was asked and answers the messages planted for the side whose
//! tree it was asked in, and `objcopy` copies its input whole, so a bench's digest is that of
//! its planted file. No network; `bash` and `python3` are the runner's.
//!
//! Every scenario holds that the step ends with exit 0 (it judges nothing) and says exactly one
//! `builds:` line in the summary.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // checked fixtures for the gate itself

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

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

/// Asked in `bench-<side>`, it writes its arguments, target dir and flags to `asked-<side>`
/// and answers `messages-<side>.jsonl`; `cargo-exit-<side>`, where planted, is its exit.
const FAKE_CARGO: &str = r#"#!/usr/bin/env bash
side=$(basename "$PWD")
side=${side#bench-}
{
  echo "args: $*"
  echo "target: $CARGO_TARGET_DIR"
  echo "rustflags: $RUSTFLAGS"
} > "$RUNNER_TEMP/asked-$side"
if [ -f "$RUNNER_TEMP/cargo-exit-$side" ]; then
  exit "$(cat "$RUNNER_TEMP/cargo-exit-$side")"
fi
cat "$RUNNER_TEMP/messages-$side.jsonl"
"#;

/// `objcopy -O binary --only-section=.text IN OUT`: OUT is IN whole, or nothing where IN's
/// name ends in `-no-text`.
const FAKE_OBJCOPY: &str = r#"#!/usr/bin/env bash
[ "$1 $2 $3" = "-O binary --only-section=.text" ] || exit 9
case "$4" in
  *-no-text) exit 1 ;;
esac
cp "$4" "$5"
"#;

/// The measured arguments a side's attempt 1 gave `cargo bench`.
const ARGS: [&str; 13] = [
    "bench",
    "--locked",
    "--features",
    "full",
    "--bench",
    "hash_bench",
    "--bench",
    "wire_codec",
    "--",
    "--noplot",
    "--sample-size",
    "10",
    "--warm-up-time",
];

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
        for sub in [
            "bin",
            "bench-head",
            "bench-base",
            "exe",
            "bench-results/base1",
            "bench-results/head1",
        ] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for (name, text) in [("cargo", FAKE_CARGO), ("objcopy", FAKE_OBJCOPY)] {
            let path = dir.join("bin").join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
        }
        let path = format!(
            "{}:{}",
            dir.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let runner = Runner { dir, path };
        for side in ["base", "head"] {
            runner.args(side, &json!(ARGS));
        }
        runner
    }

    /// The side's recorded `cargo bench` arguments.
    fn args(&self, side: &str, args: &Value) {
        std::fs::write(
            self.dir.join(format!("bench-results/{side}1/cargo.json")),
            serde_json::to_vec(args).unwrap(),
        )
        .unwrap();
    }

    /// The side's build: each bench's executable holding `code`, cargo's answer naming them,
    /// each `fresh` unless named in `rebuilt`.
    fn build(&self, side: &str, benches: &[(&str, &str)], rebuilt: &[&str]) {
        let mut answer = String::from("{\"reason\":\"build-script-executed\"}\nnot json\n");
        let library = json!({
            "reason": "compiler-artifact",
            "target": {"name": "bsv_rs", "kind": ["lib"]},
            "fresh": true,
            "executable": null,
        });
        answer.push_str(&format!("{library}\n"));
        for (bench, code) in benches {
            let exe = self.dir.join("exe").join(format!("{side}-{bench}"));
            std::fs::write(&exe, code).unwrap();
            let message = json!({
                "reason": "compiler-artifact",
                "target": {"name": bench, "kind": ["bench"]},
                "fresh": !rebuilt.contains(bench),
                "executable": exe,
            });
            answer.push_str(&format!("{message}\n"));
        }
        answer.push_str("{\"reason\":\"build-finished\",\"success\":true}\n");
        std::fs::write(self.dir.join(format!("messages-{side}.jsonl")), answer).unwrap();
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
            .env("AB_RUSTFLAGS", "-Dwarnings --cap-lints=warn")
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

    fn asked(&self, side: &str) -> String {
        std::fs::read_to_string(self.dir.join(format!("asked-{side}"))).unwrap_or_default()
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

#[test]
fn two_trees_of_one_code_are_said_the_same_and_each_side_is_asked_by_its_recipe() {
    let runner = Runner::new("same");
    let benches = [("hash_bench", "code one"), ("wire_codec", "code two")];
    runner.build("base", &benches, &[]);
    runner.build("head", &benches, &[]);
    assert_eq!(
        runner.line(),
        "builds: same code (2 benches, each .text equal on both sides)"
    );
    for side in ["base", "head"] {
        let asked = runner.asked(side);
        // The measured arguments before their `--`, then the query that builds nothing.
        assert!(
            asked.contains(
                "args: bench --locked --features full --bench hash_bench --bench wire_codec --no-run --message-format=json\n"
            ),
            "{asked}"
        );
        let target = runner.dir.join(format!("bsv-rs-bench-target-{side}"));
        assert!(
            asked.contains(&format!("target: {}\n", target.display())),
            "{asked}"
        );
        assert!(
            asked.contains("rustflags: -Dwarnings --cap-lints=warn\n"),
            "{asked}"
        );
    }
    let record = runner.record();
    assert_eq!(
        record["line"],
        "builds: same code (2 benches, each .text equal on both sides)"
    );
    let digest = record["text_sha256"]["base"]["wire_codec"]
        .as_str()
        .unwrap();
    assert_eq!(digest.len(), 64);
    assert_eq!(record["text_sha256"]["head"]["wire_codec"], digest);
}

#[test]
fn a_bench_whose_code_differs_is_named_with_the_count() {
    let runner = Runner::new("differ");
    runner.build("base", &[("hash_bench", "one"), ("wire_codec", "two")], &[]);
    runner.build("head", &[("hash_bench", "one"), ("wire_codec", "TWO")], &[]);
    assert_eq!(
        runner.line(),
        "builds: 1 of 2 benches differ in their .text: wire_codec"
    );
    let record = runner.record();
    assert_ne!(
        record["text_sha256"]["base"]["wire_codec"],
        record["text_sha256"]["head"]["wire_codec"]
    );
}

#[test]
fn a_bench_one_side_alone_built_is_named_apart() {
    let runner = Runner::new("alone");
    runner.build("base", &[("hash_bench", "one")], &[]);
    runner.build("head", &[("hash_bench", "one"), ("numbers", "new")], &[]);
    assert_eq!(
        runner.line(),
        "builds: same code (1 bench, each .text equal on both sides); on one side alone: numbers"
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

    // A query that would build again is not the measured build.
    let runner = Runner::new("rebuilt");
    runner.build("base", &benches, &[]);
    runner.build("head", &benches, &["hash_bench"]);
    not_read(&runner, "cargo built the head's bench hash_bench again");

    // No record of the side's arguments: its attempt never reached cargo.
    let runner = Runner::new("no-record");
    runner.build("base", &benches, &[]);
    runner.build("head", &benches, &[]);
    std::fs::remove_file(runner.dir.join("bench-results/base1/cargo.json")).unwrap();
    not_read(&runner, "the base's cargo arguments were not read");

    // A record that holds no `cargo bench` arguments.
    let runner = Runner::new("bad-record");
    runner.build("base", &benches, &[]);
    runner.build("head", &benches, &[]);
    runner.args("head", &json!(["build", "--locked"]));
    not_read(
        &runner,
        "the head's cargo.json holds no cargo bench arguments",
    );

    // cargo refused the query.
    let runner = Runner::new("cargo-failed");
    runner.build("base", &benches, &[]);
    runner.build("head", &benches, &[]);
    std::fs::write(runner.dir.join("cargo-exit-base"), "101").unwrap();
    not_read(
        &runner,
        "cargo ended with exit 101 when asked for the base's benches",
    );

    // cargo named no bench.
    let runner = Runner::new("no-bench");
    runner.build("base", &[], &[]);
    runner.build("head", &benches, &[]);
    not_read(&runner, "cargo named no bench executable of the base");

    // An executable with no .text read.
    let runner = Runner::new("no-text");
    runner.build("base", &benches, &[]);
    runner.build("head", &[("hash_bench-no-text", "one")], &[]);
    not_read(
        &runner,
        "objcopy read no .text section of head-hash_bench-no-text",
    );
}

#[test]
fn the_step_writes_its_line_where_no_results_folder_was_made() {
    let runner = Runner::new("no-results");
    std::fs::remove_dir_all(runner.dir.join("bench-results")).unwrap();
    let line = runner.line();
    assert!(
        line.starts_with("builds: NOT READ (the base's cargo arguments were not read"),
        "{line}"
    );
}
