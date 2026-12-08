//! A `--measure` run writes the arguments it gave `cargo bench` to its output folder's
//! `cargo.json` (#1346): `tools/layouts/measure.py` asks cargo for the bench executables of
//! that build by them. The binary is run with a stand-in `cargo` first on its `PATH` that
//! records the arguments it was given and builds nothing.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // checked fixtures for the gate itself

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

fn scratch() -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("bench-compare-measure-args-{}", std::process::id()));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

#[test]
fn a_measure_run_records_the_arguments_its_cargo_was_given_1346() {
    let dir = scratch();
    let repo = dir.join("tree");
    std::fs::create_dir_all(repo.join("benches")).unwrap();
    std::fs::write(repo.join("benches/hash_bench.rs"), "fn main() {}\n").unwrap();
    let stand_in = dir.join("bin");
    std::fs::create_dir_all(&stand_in).unwrap();
    let given = dir.join("given.txt");
    let cargo = stand_in.join("cargo");
    std::fs::write(
        &cargo,
        "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$STAND_IN_GIVEN\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![stand_in.clone()];
    paths.extend(std::env::split_paths(&path));
    let output = dir.join("out");
    let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
        .args(["--measure", "--skip", "script_spend", "--output"])
        .arg(&output)
        .arg("--repo")
        .arg(&repo)
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .env("STAND_IN_GIVEN", &given)
        .env_remove("BSV_SCRIPT_CORPUS")
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    // The stand-in prints no row, so the run itself is refused after its cargo: what is
    // judged here is the record of what that cargo was given.
    let given: Vec<String> = std::fs::read_to_string(&given)
        .unwrap_or_else(|e| panic!("the stand-in cargo was not run ({e}): {text}"))
        .lines()
        .map(str::to_owned)
        .collect();
    let recorded = std::fs::read(output.join("cargo.json"))
        .unwrap_or_else(|e| panic!("no cargo.json in the run's output ({e}): {text}"));
    let recorded: Vec<String> = serde_json::from_slice(&recorded).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(given.first().map(String::as_str), Some("bench"), "{text}");
    assert!(given.iter().any(|a| a == "hash_bench"), "{given:?}");
    assert_eq!(recorded, given, "{text}");
}
