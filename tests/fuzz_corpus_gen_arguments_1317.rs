//! #1317: the fuzz corpus generator never takes a flag for a folder it writes.
//!
//! `fuzz/corpus-gen`'s `--out` and `--rest` each name a folder to write; its
//! command line is read by `fuzz/corpus-gen/src/arguments.rs` before anything
//! is written, and this binary compiles that file alone, so the rule is held
//! without building the generator. A value that begins with `-`, a flag
//! without its value, a flag given twice and an argument the generator does
//! not know are refused in words; `--help` and `-h` ask for the usage alone.
//! The generator's `main` is read as text too: it reads its command line
//! through that file ahead of every call that writes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../fuzz/corpus-gen/src/arguments.rs"]
mod arguments;

use arguments::{read, Command};
use std::path::PathBuf;

fn line(args: &[&str]) -> Result<Command, String> {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    read(&args)
}

#[test]
fn a_folder_to_write_that_begins_with_a_dash_is_refused_in_words_1317() {
    for flag in ["--out", "--rest"] {
        for dir in ["-x", "-h2", "--output"] {
            let words = line(&[flag, dir]).expect_err(&format!("{flag} {dir} was read"));
            assert!(
                words.contains("begins with `-`: a flag is no folder to write"),
                "{flag} {dir}: {words}"
            );
        }
        let taken = line(&[flag, "./-x"]).unwrap();
        let named = Some(PathBuf::from("./-x"));
        let expected = if flag == "--out" {
            Command::Generate {
                out: named,
                rest: None,
                door_only: false,
            }
        } else {
            Command::Generate {
                out: None,
                rest: named,
                door_only: false,
            }
        };
        assert_eq!(taken, expected, "{flag} ./-x");
    }
}

#[test]
fn a_flag_without_its_folder_given_twice_or_unknown_is_refused_1317() {
    for (args, words) in [
        (&["--out"][..], "--out needs a folder"),
        (&["--door-only", "--rest"][..], "--rest needs a folder"),
        (&["--out", "a", "--out", "b"][..], "--out is given twice"),
        (&["--outt", "a"][..], "unknown argument \"--outt\""),
        (&["a"][..], "unknown argument \"a\""),
    ] {
        let refused = line(args).expect_err(&format!("{args:?} was read"));
        assert!(refused.contains(words), "{args:?}: {refused}");
    }
}

#[test]
fn help_asks_for_the_usage_alone_wherever_it_stands_1317() {
    for args in [
        &["--help"][..],
        &["-h"],
        &["--out", "--help"],
        &["--rest", "a", "-h"],
    ] {
        assert_eq!(line(args), Ok(Command::Help), "{args:?}");
    }
    assert!(arguments::USAGE.contains("--out <dir>"));
}

#[test]
fn the_generators_own_lines_are_read_as_before_1317() {
    assert_eq!(
        line(&[]),
        Ok(Command::Generate {
            out: None,
            rest: None,
            door_only: false
        })
    );
    assert_eq!(
        line(&["--rest", "r", "--out", "o", "--door-only"]),
        Ok(Command::Generate {
            out: Some(PathBuf::from("o")),
            rest: Some(PathBuf::from("r")),
            door_only: true,
        })
    );
    assert_eq!(line(&["--args-census"]), Ok(Command::Census));
}

#[test]
fn the_generator_reads_its_command_line_before_it_writes_1317() {
    let main = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fuzz/corpus-gen/src/main.rs"
    ))
    .unwrap();
    let body = &main[main.find("\nfn main() {").expect("fn main")..];
    let read = body
        .find("arguments::read(&args)")
        .expect("main reads its arguments");
    for write in ["door_corpus(", "generate(", "args_census("] {
        let at = body.find(write).expect(write);
        assert!(read < at, "{write} stands ahead of the arguments' reading");
    }
    assert!(
        !body.contains("std::env::args().any"),
        "main reads a flag past arguments.rs"
    );
}
