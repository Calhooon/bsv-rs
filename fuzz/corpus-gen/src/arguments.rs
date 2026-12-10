//! The generator's command line (#1317): what it is told to do, read before
//! anything is written.
//!
//! `--help` and `-h` print the usage and write nothing. `--out` and `--rest`
//! each name a folder to write: a value that begins with `-` is a flag in the
//! wrong place, never a folder, and is refused in words (a folder of such a
//! name is still reached as `./-name`); so is a flag given without its value,
//! given twice, or one the generator does not know, each of which would
//! otherwise rewrite the tree's own `fuzz/corpus/`.

use std::path::PathBuf;

/// What `--help` prints.
pub(crate) const USAGE: &str = "\
corpus-gen: writes the fuzz targets' seed corpora from the tree's own vectors

usage: cargo run --release --manifest-path fuzz/corpus-gen/Cargo.toml -- [OPTIONS]

  --out <dir>    write under <dir>, leaving fuzz/corpus/ alone
  --rest <dir>   write the sibling's other seed rows under <dir>
  --door-only    write fuzz_verify_input's seeds alone
  --args-census  print which recorded wallet arguments read, and write nothing
  -h, --help     print this text and write nothing

A folder to write that begins with `-` is refused: write ./-name to mean one.";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    /// Print [`USAGE`] and write nothing.
    Help,
    /// Print the census of the recorded wallet arguments and write nothing.
    Census,
    /// Write the seeds: under `out` (the tree's `fuzz/corpus/` when `None`),
    /// the sibling's other rows under `rest`, `fuzz_verify_input`'s alone
    /// when `door_only`.
    Generate {
        out: Option<PathBuf>,
        rest: Option<PathBuf>,
        door_only: bool,
    },
}

/// Reads the arguments after the program's name; `Err` holds the words of a
/// refusal, and nothing has been written.
pub(crate) fn read(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(Command::Help);
    }
    let mut out = None;
    let mut rest = None;
    let mut door_only = false;
    let mut census = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--out" => &mut out,
            "--rest" => &mut rest,
            "--door-only" => {
                door_only = true;
                continue;
            }
            "--args-census" => {
                census = true;
                continue;
            }
            other => return Err(format!("unknown argument {other:?}; `--help` says more")),
        };
        if slot.is_some() {
            return Err(format!("{arg} is given twice"));
        }
        let dir = args.next().ok_or_else(|| format!("{arg} needs a folder"))?;
        if dir.starts_with('-') {
            return Err(format!(
                "{arg} {dir:?} begins with `-`: a flag is no folder to write \
                 (write ./{dir} to mean a folder of that name)"
            ));
        }
        *slot = Some(PathBuf::from(dir));
    }
    if census {
        return Ok(Command::Census);
    }
    Ok(Command::Generate {
        out,
        rest,
        door_only,
    })
}
